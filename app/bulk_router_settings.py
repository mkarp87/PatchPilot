"""Inventory-only bulk changes; never issue live router commands."""
from . import db


def fields(transport='', rest_port='', ssh_port='', secure='', group='', canary=''):
    changes = {}
    if transport:
        if transport not in ('auto','rest','ssh'):
            raise ValueError('Invalid monitoring transport')
        changes['transport'] = transport
    for key, value in [('rest_port',rest_port),('ssh_port',ssh_port)]:
        if value:
            if not str(value).isascii() or not str(value).isdigit() or not 1 <= int(value) <= 65535:
                raise ValueError('Invalid '+key)
            changes[key] = int(value)
    if secure:
        if secure != 'yes':
            raise ValueError('Invalid TLS setting')
        changes.update(rest_scheme='https',verify_tls=1)
    if group:
        if group == 'none':
            changes['group_id'] = None
        elif str(group).isascii() and str(group).isdigit() and int(group) > 0:
            changes['group_id'] = int(group)
        else:
            raise ValueError('Invalid group')
    if canary:
        if canary not in ('yes','no'):
            raise ValueError('Invalid test-router setting')
        changes['canary'] = int(canary=='yes')
    if not changes:
        raise ValueError('Choose at least one field to change')
    return changes


def apply(ids, changes):
    ids = sorted(set(ids))
    allowed = {'transport','rest_port','ssh_port','rest_scheme','verify_tls','group_id','canary'}
    if not ids or not changes or set(changes)-allowed:
        raise ValueError('Invalid bulk change')
    with db.conn() as c:
        c.execute('BEGIN IMMEDIATE')
        try:
            if c.execute("SELECT 1 FROM jobs WHERE status IN ('running','queued','waiting') LIMIT 1").fetchone():
                raise ValueError('Wait until active jobs finish before bulk editing')
            if changes.get('group_id') is not None and not c.execute("SELECT 1 FROM groups WHERE id=? AND kind='mikrotik'",(changes['group_id'],)).fetchone():
                raise ValueError('Router group does not exist')
            for i in ids:
                row = c.execute('SELECT rest_scheme,rest_port FROM mikrotik_devices WHERE id=?',(i,)).fetchone()
                if not row:
                    raise ValueError('One or more selected routers no longer exist')
                selected = dict(changes)
                if selected.get('rest_scheme')=='https' and 'rest_port' not in selected and row['rest_scheme']!='https' and row['rest_port'] in (None,80):
                    selected['rest_port']=443
                c.execute('UPDATE mikrotik_devices SET '+','.join(k+'=?' for k in selected)+' WHERE id=?',(*selected.values(),i))
            c.execute('COMMIT')
        except Exception:
            c.execute('ROLLBACK')
            raise
    return len(ids)
