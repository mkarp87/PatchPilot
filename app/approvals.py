"""Non-blocking approvals.

A job that needs approval files a pending approval (with everything needed to run the work
later as `payload`) and finishes as 'deferred', freeing the queue. When someone approves - in
Telegram or the web GUI, minutes or hours later - the work is submitted as a new job, either
right away or at the group's next maintenance window.
"""
import json
import time
from datetime import datetime, timezone

from . import timezones, db

LABELS = {
    "now": "✅ Approved - running now", "noreboot": "🔁 Approved without reboots - running now",
    "later": "🌙 Approved - will run at the next maintenance window", "deny": "❌ Denied",
    "expired": "⌛ Expired", "superseded": "♻️ Superseded by a newer request", "fired": "▶️ Started",
}
DEFERRED = "deferred"  # return value for job functions that handed their work to an approval


def _next_window(group_id):
    from . import scheduler
    j = scheduler.sched.get_job(f"window-{group_id}") if group_id else None
    return j.next_run_time if j else None


def _group_of(p):
    """The payload's group, or the one group all its targets share (so manual batches can use 'next window')."""
    if p.get("group_id"):
        return p["group_id"]
    ids, table = p.get("ids"), "mikrotik_devices" if p["fn"].startswith("mikrotik") else "linux_hosts"
    if p["fn"] == "mikrotik_promote":
        r = db.one("SELECT rest_ids FROM mt_rollouts WHERE id=?", (p["rollout_id"],))
        ids = json.loads(r["rest_ids"]) if r else []
    if not ids:
        return None
    gs = db.q(f"SELECT DISTINCT group_id FROM {table} WHERE id IN ({','.join('?' * len(ids))})", list(ids))
    return gs[0]["group_id"] if len(gs) == 1 else None


def buttons_for(a):
    p = json.loads(a["payload"])
    b = [{"text": "✅ Run now" if p["fn"] != "linux_reboot" else "✅ Reboot now", "callback_data": f"ap:{a['id']}:now"}]
    if p["fn"] == "linux_update" and p.get("reboot_mode") != "never":
        b.append({"text": "🔁 Now, no reboots", "callback_data": f"ap:{a['id']}:noreboot"})
    if _next_window(_group_of(p)):
        b.append({"text": "🌙 At next window", "callback_data": f"ap:{a['id']}:later"})
    b.append({"text": "❌ Deny", "callback_data": f"ap:{a['id']}:deny"})
    return b


def create(job, title, body, payload, group_key=None):
    """File a pending approval and notify. Returns the approval id."""
    from . import telegram
    if group_key:
        for old in db.q("SELECT id FROM approvals WHERE group_key=? AND status IN ('pending','later')", (group_key,)):
            decide(old["id"], "superseded", "newer request")
    aid = db.ex("INSERT INTO approvals(job_id, title, body, payload, group_key, status, created) "
                "VALUES (?,?,?,?,?, 'pending', ?)", (job.id, title, body, json.dumps(payload), group_key, db.now()))
    a = db.one("SELECT * FROM approvals WHERE id=?", (aid,))
    exp = int(db.get_setting("tg_expire_days", 7) or 0)
    job.log(f"Filed pending approval #{aid}: {title}. This job ends here; the work will start as a "
            f"new job once approved (Telegram or the Approvals page)."
            + (f" Expires after {exp} day(s)." if exp else ""))
    if telegram.enabled():
        try:
            msg = telegram.send(f"🛠 <b>{telegram.esc(title)}</b>\n\n{body}\n\n<i>Pending approval #{aid} - "
                                f"no rush, this waits for you.</i>", buttons_for(a))
            db.update("approvals", aid, message_id=msg["message_id"])
        except Exception as e:  # noqa: BLE001
            job.log(f"Could not send Telegram message ({e}); approve from the Approvals page.")
    return aid


def decide(aid, decision, who):
    """Record a decision once. Returns a short text for the person who pressed the button."""
    from . import telegram
    a = db.one("SELECT * FROM approvals WHERE id=?", (aid,))
    if not a:
        return "Unknown request"
    allowed_from = ("pending",) if decision != "superseded" else ("pending", "later")
    if a["status"] not in allowed_from:
        return "Already decided"
    run_at = None
    if decision == "later":
        nw = _next_window(_group_of(json.loads(a["payload"])))
        if not nw:
            return "No maintenance window is set for this group"
        run_at = nw.timestamp()
    with db.conn() as c:
        cur = c.execute("UPDATE approvals SET status=?, decided_by=?, decided_at=?, run_at=? WHERE id=? AND status=?",
                        (decision, who, db.now(), run_at, aid, a["status"]))
        if cur.rowcount == 0:
            return "Already decided"
    label = LABELS.get(decision, decision)
    if decision == "later":
        label += f" ({timezones.local(run_at):%a %d %b %H:%M %Z})"
    if a.get("message_id"):
        telegram.edit(a["message_id"], f"🛠 <b>{telegram.esc(a['title'])}</b>\n\n{a['body']}\n\n"
                                       f"<b>{label}</b> — {telegram.esc(who)}")
    if decision in ("now", "noreboot"):
        fire(aid, decision)
    return label


def fire(aid, decision="now"):
    from . import jobs, linux, mikrotik
    a = db.one("SELECT * FROM approvals WHERE id=?", (aid,))
    p = json.loads(a["payload"])
    title = f"{a['title']} (approved #{aid})"
    if p["fn"] == "linux_update":
        rm = "never" if decision == "noreboot" else p.get("reboot_mode")
        jid = jobs.submit("maint-linux", title, linux.update_batch, p["ids"], p.get("halt", True), rm,
                          lane="maint", approval=False, label=p.get("label", "Update"))
    elif p["fn"] == "linux_reboot":
        jid = jobs.submit("maint-linux", title, linux.reboot_batch, p["ids"], p.get("halt", True),
                          p.get("only_required", False), lane="maint", label=p.get("label", "Reboots"))
    elif p["fn"] == "mikrotik_update":
        jid = jobs.submit("maint-mikrotik", title, mikrotik.update_batch, p["ids"], p.get("halt", True),
                          lane="maint", approval=False, label=p.get("label", "Router update"), group_id=p.get("group_id"))
    elif p["fn"] == "mikrotik_rollout":
        jid = jobs.submit("maint-mikrotik", title, mikrotik.start_rollout, p["ids"], p.get("label", "Staged rollout"),
                          p.get("group_id"), lane="maint")
    elif p["fn"] == "mikrotik_promote":
        db.update("mt_rollouts", p["rollout_id"], stage="approved")
        jid = jobs.submit("maint-mikrotik", title, mikrotik.run_stage2, p["rollout_id"], lane="maint")
    else:
        return None
    db.update("approvals", aid, fired_job_id=jid)
    return jid


def tick():
    """Every minute: start 'at next window' approvals that are due; expire stale pending ones."""
    now = time.time()
    for a in db.q("SELECT id FROM approvals WHERE status='later' AND fired_job_id IS NULL AND run_at <= ?", (now,)):
        fire(a["id"])
    days = int(db.get_setting("tg_expire_days", 7) or 0)
    if days:
        cutoff = datetime.fromtimestamp(now - days * 86400, timezone.utc).isoformat(timespec="seconds")
        for a in db.q("SELECT id FROM approvals WHERE status='pending' AND created < ?", (cutoff,)):
            decide(a["id"], "expired", f"no answer in {days} day(s)")
