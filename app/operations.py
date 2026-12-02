"""Compact operational reporting and consistent online recovery exports."""
from contextlib import closing
import csv
import io
import os
import shutil
import sqlite3
import tarfile
import tempfile
from pathlib import Path
from . import db, router_backups
from .config import DATA_DIR, DB_PATH


def storage():
    total, used, free = shutil.disk_usage(DATA_DIR)
    def size(p):
        return sum(f.stat().st_size for f in p.rglob('*') if f.is_file() and not f.is_symlink()) if p.is_dir() else 0
    return dict(total=total, used=used, free=free, percent=round(100*used/total), router_backups=size(DATA_DIR/'router-backups'), database=sum(p.stat().st_size for p in DATA_DIR.glob('patchpilot.db*') if p.is_file()))


def inventory():
    rows=[]
    for table, kind in [('linux_hosts','Linux'),('mikrotik_devices','MikroTik')]:
        for r in db.q(f'SELECT d.*, g.name AS group_name FROM {table} d LEFT JOIN groups g ON g.id=d.group_id ORDER BY g.name,d.name'):
            rows.append(dict(kind=kind,id=r['id'],name=r['name'],group=r['group_name'] or 'Ungrouped',status=r['status'],last_check=r['last_check'] or '',installed=r.get('installed') or '',latest=r.get('latest') or '',reboot=bool(r.get('reboot_required')),pending=r.get('pending_count')))
    return rows


def report(command):
    rows=inventory()
    if command=='storage':
        s=storage(); return f"Storage: {s['percent']}% used; {s['free']//1048576} MiB free; router backups {s['router_backups']//1048576} MiB"
    if command in ('health','compliance','dailyreport'):
        return '\n'.join(f"{k}: {sum(r['status']==good for r in rows if r['kind']==k)}/{sum(r['kind']==k for r in rows)} current" for k,good in [('Linux','ok'),('MikroTik','compliant')]) + f"\nUnreachable: {sum(r['status']=='unreachable' for r in rows)}; pending reboots: {sum(r['reboot'] for r in rows)}"
    if command=='offline': return '\n'.join(r['name'] for r in rows if r['status']=='unreachable') or 'No known unreachable devices'
    if command=='rebootrequired': return '\n'.join(r['name'] for r in rows if r['reboot']) or 'No known pending reboots'
    if command=='versions':
        from . import router_policy
        return '\n'.join(f"{d['name']}: installed {d['installed'] or '?'}, approved {router_policy.target(d) or 'automatic'}, latest {d['latest'] or '?'}" for d in db.q('SELECT * FROM mikrotik_devices ORDER BY name')) or 'No routers'
    if command=='backups': return '\n'.join(f"{r['name']}: {len(router_backups.list_backups(r['id']))} archived sets" for r in rows if r['kind']=='MikroTik') or 'No routers'
    if command=='failed': return '\n'.join(f"#{r['id']} {r['title']}" for r in db.q("SELECT id,title FROM jobs WHERE status='failed' ORDER BY id DESC LIMIT 10")) or 'No failed jobs'
    if command=='schedule':
        from . import scheduler
        return '\n'.join(f'{k}: {v}' for k,v in scheduler.next_runs().items()) or 'No scheduled jobs'
    return ''


def csv_report():
    out=io.StringIO(); fields=['kind','id','name','group','status','last_check','installed','latest','reboot','pending']; w=csv.DictWriter(out,fieldnames=fields); w.writeheader()
    for row in inventory():
        w.writerow({k:("'"+v if isinstance(v,str) and v.startswith(('=','+','-','@','\t','\r')) else v) for k,v in row.items()})
    return out.getvalue()


def recovery_export(destination):
    """Snapshot SQLite using its online backup API; include only essential files."""
    with tempfile.TemporaryDirectory(dir=DATA_DIR) as tmp:
        snapshot=Path(tmp)/'patchpilot.db'
        with closing(sqlite3.connect(DB_PATH)) as src, closing(sqlite3.connect(snapshot)) as dst:
            src.backup(dst)
            if dst.execute('PRAGMA quick_check').fetchall()!=[('ok',)]: raise ValueError('Database integrity check failed')
            # Do not restore active jobs into a new process.
            dst.execute("UPDATE jobs SET status='failed', finished=? WHERE status IN ('running','queued','waiting')",(db.now(),)); dst.execute("UPDATE approvals SET status='expired' WHERE status IN ('pending','later','now','noreboot')"); dst.execute("UPDATE mt_rollouts SET stage='cancelled' WHERE stage NOT IN ('done','halted','superseded','cancelled')"); dst.commit()
        with tarfile.open(fileobj=destination,mode='w:gz') as tar:
            tar.add(snapshot,arcname='data/patchpilot.db')
            for name in ('secret.key','session.key','keys/id_ed25519','keys/id_ed25519.pub','known_hosts'):
                p=DATA_DIR/name
                if p.is_file() and not p.is_symlink(): tar.add(p,arcname='data/'+name)
                elif name!='known_hosts': raise ValueError('Missing recovery file: '+name)


def monitor():
    from . import telegram
    if not telegram.enabled() or not telegram.cfg()['notify']: return
    s=storage(); level=2 if s['percent']>=90 else 1 if s['percent']>=80 else 0
    previous=db.get_setting('storage_alert_level',0)
    if level and level!=previous:
        telegram.send(telegram.esc(report('storage')))
    db.set_setting('storage_alert_level',level)


def daily_report():
    from . import telegram
    if db.get_setting('ops_daily_report',False) and telegram.enabled() and telegram.cfg()['notify']:
        telegram.send(telegram.esc(report('dailyreport')))
