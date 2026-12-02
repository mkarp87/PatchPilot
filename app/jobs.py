"""Background job queues.

Two lanes, each processed by a single worker thread:
  * 'maint'  - update batches (Linux + MikroTik). Strictly one at a time.
  * 'check'  - status refreshes and enrollments.
Every job has a log stored in the DB so the GUI can tail it.
"""
import queue
import threading
import traceback
from datetime import datetime

from . import timezones, db

_queues = {"maint": queue.Queue(), "check": queue.Queue()}
_cancel = set()
_cancel_lock = threading.Lock()


class Job:
    def __init__(self, job_id):
        self.id = job_id
        self._buf = []
        self._lock = threading.Lock()

    def log(self, msg: str):
        stamp = timezones.local().strftime("%H:%M:%S %Z %z")
        lines = "".join(f"[{stamp}] {line}\n" for line in str(msg).rstrip("\n").split("\n"))
        with self._lock:
            db.ex("UPDATE jobs SET log = log || ? WHERE id=?", (lines, self.id))

    @property
    def cancelled(self) -> bool:
        with _cancel_lock:
            return self.id in _cancel


def submit(kind: str, title: str, fn, *args, lane: str = "check", **kwargs) -> int:
    job_id = db.ex("INSERT INTO jobs(kind,title,status,created) VALUES (?,?, 'queued', ?)", (kind, title, db.now()))
    _queues[lane].put((job_id, fn, args, kwargs))
    return job_id


def cancel(job_id: int):
    with _cancel_lock:
        _cancel.add(job_id)
    db.ex("UPDATE jobs SET status='cancelled', finished=? WHERE id=? AND status='queued'", (db.now(), job_id))


def _worker(lane):
    q = _queues[lane]
    while True:
        job_id, fn, args, kwargs = q.get()
        row = db.one("SELECT status FROM jobs WHERE id=?", (job_id,))
        if not row or row["status"] == "cancelled":
            continue
        db.update("jobs", job_id, status="running", started=db.now())
        job = Job(job_id)
        try:
            ok = fn(job, *args, **kwargs)
            status = ("cancelled" if job.cancelled else "deferred" if ok == "deferred"
                      else "failed" if ok is False else "success")
        except Exception as e:  # noqa: BLE001
            job.log(f"ERROR: {e}")
            job.log(traceback.format_exc())
            status = "failed"
        db.update("jobs", job_id, status=status, finished=db.now())
        with _cancel_lock:
            _cancel.discard(job_id)


def start_workers():
    for lane in _queues:
        threading.Thread(target=_worker, args=(lane,), daemon=True, name=f"jobs-{lane}").start()


def lane_busy(lane="maint") -> bool:
    return db.one("SELECT 1 FROM jobs WHERE status='running' AND kind LIKE ?", (f"{lane}%",)) is not None


def clear_history():
    """Remove terminal, unreferenced jobs; retain approval audit links and cleanup previews."""
    with db.conn() as c:
        return c.execute("""DELETE FROM jobs
            WHERE status IN ('success','failed','cancelled','deferred')
              AND NOT EXISTS (SELECT 1 FROM approvals a WHERE a.job_id=jobs.id OR a.fired_job_id=jobs.id)
              AND NOT EXISTS (SELECT 1 FROM settings s WHERE s.key='cleanup_preview_' || jobs.id)""").rowcount
