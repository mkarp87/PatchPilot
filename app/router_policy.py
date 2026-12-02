"""RouterOS compliance targets and durable release notification deduplication."""
import re
import threading
from . import db

_lock = threading.RLock()


def version_key(value):
    m = re.fullmatch(r'(\d+)\.(\d+)(?:\.(\d+))?(?:(beta|rc)(\d+))?', value or '')
    if not m:
        return None
    a,b,c,stage,n = m.groups()
    return int(a),int(b),int(c or 0),{None:2,'rc':1,'beta':0}[stage],int(n or 0)


def newer(latest, target):
    a,b = version_key(latest),version_key(target)
    return a is not None and b is not None and a > b


def target(dev):
    return policy(dev)[0]


def policy(dev):
    if dev.get('compliance_override'):
        return dev['compliance_override'], 'Router override'
    group = db.one("SELECT mt_compliance_override FROM groups WHERE id=?", (dev['group_id'],)) if dev.get('group_id') else None
    if group and group.get('mt_compliance_override'):
        return group['mt_compliance_override'], 'Group override'
    approved = db.get_setting('mt_compliance_version', '') or ''
    return approved, 'Global' if approved else 'Channel latest' 


def status(st, check_fw=True, approved=''):
    desired = approved or st.get('latest')
    if not desired or not st.get('installed'):
        return 'unknown'
    ok = st['installed'] == desired
    if check_fw and st.get('routerboard') and st.get('fw_current') and st.get('fw_upgrade'):
        ok = ok and st['fw_current'] == st['fw_upgrade']
    return 'compliant' if ok else 'noncompliant'


def decorate(dev):
    dev['approved_version'], dev['policy_source'] = policy(dev)
    dev['effective_target'] = dev['approved_version'] or dev.get('latest') or ''
    dev['newer_available'] = newer(dev.get('latest'), dev['approved_version'])
    dev['newer_than_global'] = newer(dev.get('latest'), db.get_setting('mt_compliance_version', ''))
    return dev


def recalculate():
    for d in db.q("SELECT d.*, COALESCE(g.mt_firmware,1) AS mt_firmware FROM mikrotik_devices d LEFT JOIN groups g ON g.id=d.group_id WHERE d.status IN ('compliant','noncompliant')"):
        s = status(d, bool(d['mt_firmware']), target(d))
        db.ex("UPDATE mikrotik_devices SET status=?,error=? WHERE id=? AND status IN ('compliant','noncompliant')", ('noncompliant' if s=='unknown' else s, 'Latest version unknown' if s=='unknown' else None,d['id']))


def alert(latest, telegram, log):
    # One notification per global approved/new release pair, across routers and restarts.
    approved = db.get_setting('mt_compliance_version', '')
    if not newer(latest, approved):
        return
    with _lock:
        if not telegram.enabled() or not telegram.cfg()['notify']:
            return
        key = 'mt_release_notice:' + approved + ':' + latest
        if db.get_setting(key, False):
            return
        try:
            telegram.send(f'<b>New MikroTik RouterOS release available</b>\nGlobal compliant version: {telegram.esc(approved)}\nNewer version available: {telegram.esc(latest)}\nProduction compliance target has not changed.')
            db.set_setting(key, True)
        except Exception:
            log('  Telegram release notification failed; will retry on a later check')


def install_target(installed, latest, approved, pin=None):
    if approved and pin and approved != pin:
        raise ValueError('Rollout pin conflicts with configured compliance target; restart rollout after reviewing policy')
    desired = approved or pin or latest
    if desired and installed != desired and latest != desired:
        raise ValueError(f'Approved RouterOS {desired} is not offered by the configured channel (latest: {latest or "unknown"}); no automatic downgrade or alternate package installation')
    if desired and newer(installed, desired):
        raise ValueError(f'Installed RouterOS {installed} is newer than target {desired}; automatic downgrade is disabled')
    return desired
