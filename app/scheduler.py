"""Maintenance windows (per group) and periodic status checks."""
import os

from apscheduler.schedulers.background import BackgroundScheduler
from apscheduler.triggers.cron import CronTrigger
from apscheduler.triggers.interval import IntervalTrigger

from . import approvals, db, jobs, linux, mikrotik, telegram, vpn, log_retention, timezones, management_networks
from datetime import datetime, timezone

sched = BackgroundScheduler(timezone=os.environ.get("TZ", "UTC"))


def _run_window(group_id):
    g = db.one("SELECT * FROM groups WHERE id=?", (group_id,))
    if not g or not g["window_enabled"]:
        return
    if g["kind"] == "linux":
        ids = [r["id"] for r in db.q("SELECT id FROM linux_hosts WHERE group_id=? ORDER BY name", (group_id,))]
        if ids:
            jobs.submit("maint-linux", f"Maintenance window: {g['name']} ({len(ids)} servers)",
                        linux.update_batch, ids, bool(g["halt_on_failure"]), None,
                        telegram.cfg()["approve_scheduled"], f"Maintenance window '{g['name']}'",
                        group_id=g["id"], lane="maint")
    else:
        ids = [r["id"] for r in db.q("SELECT id FROM mikrotik_devices WHERE group_id=? ORDER BY name", (group_id,))]
        if ids:
            # Groups with test routers get a staged rollout; others a plain ordered batch.
            jobs.submit("maint-mikrotik", f"Maintenance window: {g['name']} ({len(ids)} routers)",
                        mikrotik.start_rollout, ids, f"Maintenance window '{g['name']}'", g["id"],
                        telegram.cfg()["approve_scheduled"], lane="maint")


def _periodic_check():
    lids = [r["id"] for r in db.q("SELECT id FROM linux_hosts ORDER BY name")]
    mids = [r["id"] for r in db.q("SELECT id FROM mikrotik_devices ORDER BY name")]
    if lids:
        jobs.submit("check-linux", f"Scheduled check: {len(lids)} servers", linux.check_many, lids)
    if mids:
        jobs.submit("check-mikrotik", f"Scheduled check: {len(mids)} routers", mikrotik.check_many, mids)


def renew_due_certificates():
    if not db.get_setting('mt_rest_renew', False) or db.get_setting('mt_rest_mode','manual') not in ('self','ca'):
        return
    if db.one("SELECT 1 FROM jobs WHERE status IN ('running','queued','waiting') LIMIT 1"):
        return
    now = datetime.now(timezone.utc)
    ids = []
    for d in db.q("SELECT id,rest_certificate_expiry,rest_attempt FROM mikrotik_devices WHERE transport IN ('auto','rest') AND rest_ssh_hostkey IS NOT NULL AND rest_certificate_expiry IS NOT NULL"):
        try:
            expiry = datetime.fromisoformat(d['rest_certificate_expiry'])
            if (expiry-now).total_seconds() <= 30*86400 and now.timestamp()-(d.get('rest_attempt') or 0) >= 86400:
                ids.append(d['id'])
        except (ValueError, TypeError):
            continue
    if ids:
        jobs.submit('maint-rest',f'Scheduled certificate renewal: {len(ids)} routers',mikrotik.provision_many,ids,False,True,lane='maint')


def schedule_log_cleanup():
    sched.add_job(log_retention.prune, IntervalTrigger(hours=24), id="log-retention",
                  replace_existing=True, coalesce=True, max_instances=1,
                  next_run_time=datetime.now(timezone.utc))


def reload():
    zone = timezones.current()
    for j in sched.get_jobs():
        j.remove()
    for g in db.q("SELECT * FROM groups WHERE window_enabled=1"):
        try:
            hh, mm = (g["window_time"] or "03:00").split(":")
            sched.add_job(_run_window, CronTrigger(day_of_week=g["window_days"] or "sun", hour=int(hh), minute=int(mm), timezone=zone),
                          args=[g["id"]], id=f"window-{g['id']}", misfire_grace_time=1800, coalesce=True)
        except Exception as e:  # noqa: BLE001
            print(f"bad window for group {g['name']}: {e}")
    sched.add_job(mikrotik.rollout_tick, IntervalTrigger(seconds=60), id="rollout-tick", coalesce=True)
    sched.add_job(approvals.tick, IntervalTrigger(seconds=60), id="approvals-tick", coalesce=True)
    if not management_networks.host_network():
        sched.add_job(vpn.ensure_autostart, IntervalTrigger(seconds=60), id="vpn-watchdog", coalesce=True)
    schedule_log_cleanup()
    sched.add_job(renew_due_certificates, IntervalTrigger(hours=1), id="certificate-renewal", coalesce=True, max_instances=1)
    from . import operations
    sched.add_job(operations.monitor, IntervalTrigger(minutes=30), id="storage-monitor", coalesce=True)
    sched.add_job(operations.daily_report, CronTrigger(hour=8, minute=0, timezone=zone), id="daily-report", coalesce=True)
    hours = float(db.get_setting("check_interval_hours", 6) or 0)
    if hours > 0:
        sched.add_job(_periodic_check, IntervalTrigger(hours=hours), id="periodic-check", coalesce=True)


def next_runs():
    zone = timezones.current()
    return {j.id: j.next_run_time.astimezone(zone) if j.next_run_time else None for j in sched.get_jobs()}


def start():
    if not sched.running:
        sched.start()
    reload()
