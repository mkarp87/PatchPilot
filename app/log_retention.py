"""Age out completed job output while preserving job and approval history."""
from datetime import datetime, timedelta, timezone
from . import db

DEFAULT_DAYS = 14
MAX_DAYS = 90


def retention_days():
    value = db.get_setting('log_retention_days', DEFAULT_DAYS)
    return value if type(value) is int and 1 <= value <= MAX_DAYS else DEFAULT_DAYS


def prune():
    cutoff = (datetime.now(timezone.utc) - timedelta(days=retention_days())).isoformat(timespec='seconds')
    with db.conn() as c:
        count = c.execute("""UPDATE jobs SET log='' WHERE log != ''
            AND status IN ('success','failed','cancelled','deferred')
            AND julianday(COALESCE(finished,started,created)) < julianday(?)""", (cutoff,)).rowcount
        # SQLite normally retains freed pages. Compact only when substantial space
        # is reclaimable; SQLite VACUUM needs temporary disk space.
        free = c.execute('PRAGMA freelist_count').fetchone()[0]
        page = c.execute('PRAGMA page_size').fetchone()[0]
        if free * page >= 4 * 1024 * 1024:
            import shutil
            from .config import DB_PATH
            size = DB_PATH.stat().st_size
            if shutil.disk_usage(DB_PATH.parent).free > 2 * size + 16 * 1024 * 1024:
                c.execute('VACUUM')
                c.execute('PRAGMA wal_checkpoint(TRUNCATE)')
        return count
