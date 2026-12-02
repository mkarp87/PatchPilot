"""Additional Telegram commands; all require the configured user allowlist."""
from . import timezones, db

HELP = {
    'check': '/check NAME - refresh one Linux server',
    'checkall': '/checkall - refresh all servers and routers',
    'info': '/info NAME - cached server details',
    'pending': '/pending - servers with pending patches',
    'jobs': '/jobs - active jobs',
    'history': '/history [#JOB] - recent jobs or one job status',
    'failed': '/failed - recent failed jobs',
    'reboot': '/reboot NAME - request server reboot',
    'reboots': '/reboots - servers reporting reboot required',
    'health': '/health - cached infrastructure status counts',
    'routers': '/routers - cached router status',
    'cancel': '/cancel - discard your unconfirmed requests',
    'approvals': '/approvals - pending approvals',
    'security': '/security - servers reporting security patches',
    'containers': '/containers - outdated container images',
    'menu': '/menu - interactive shortcuts',
    'upgradegroup': '/upgradegroup [NAME] - upgrade router group',
    'updategroup': '/updategroup [NAME] - update Linux group',
}
SHORTCUTS = ('upgradegroup', 'updategroup', 'pending', 'security', 'reboots', 'health', 'jobs', 'failed', 'routers', 'approvals', 'containers')


def dispatch(command, target, uid, chat, c):
    from . import telegram as t
    if command not in HELP or command in ('upgradegroup', 'updategroup'):
        return False
    if uid not in c['allowed']:
        t.send('Not authorized. Add your Telegram user ID in Settings.')
        return True
    if command == 'menu':
        t._call('sendMessage', chat_id=chat, text='PatchPilot shortcuts', reply_markup={'inline_keyboard': [
            [{'text': k.title(), 'callback_data': 'menu:' + k} for k in SHORTCUTS[i:i+3]]
            for i in range(0, len(SHORTCUTS), 3)]})
        return True
    if command == 'cancel':
        keys = [k for k, r in t._update_requests.items() if r[1:3] == (uid, chat)]
        for k in keys:
            del t._update_requests[k]
        menus = [k for k, r in t._target_menus.items() if r[1:3] == (uid, chat)]
        for k in menus:
            del t._target_menus[k]
        t.send(f'Cancelled {len(keys) + len(menus)} unconfirmed request(s). Queued jobs are unchanged.')
        return True
    if command in ('check', 'info', 'reboot'):
        rows = t._targets(False)
        matches = [r for r in rows if r['name'].casefold() == target.casefold()]
        if target.startswith('#') and target[1:].isdigit():
            matches = [r for r in rows if r['id'] == int(target[1:])]
        if len(matches) != 1:
            t.send('Specify a unique server name or #ID. Use /servers.')
            return True
        row = matches[0]
        if command == 'reboot':
            t._request_update(uid, chat, False, row, [row], 'reboot')
        elif command == 'check':
            from . import jobs, linux
            jid = jobs.submit('check-linux', 'Check ' + row['name'], linux.check_host, row['id'])
            t.send(f'Queued check #{jid}. Use /history #{jid} for status.')
        else:
            h = db.one('SELECT name,os,kernel,status,pending_count,security_count,reboot_required,last_check,last_update,uptime_s FROM linux_hosts WHERE id=?', (row['id'],))
            t._send_lines([f'<b>{t.esc(h["name"])}</b>'] + [f'{k}: {t.esc(v if v is not None else "unknown")}' for k,v in h.items() if k != 'name'])
        return True
    if command == 'checkall':
        from . import jobs, linux, mikrotik
        ids = [r['id'] for r in t._targets(False)]
        routers = [r['id'] for r in db.q('SELECT id FROM mikrotik_devices ORDER BY name,id')]
        out = []
        for kind, members, fn in [('linux', ids, linux.check_many), ('mikrotik', routers, mikrotik.check_many)]:
            if members:
                jid = jobs.submit('check-'+kind, 'Check all '+kind, fn, members)
                out.append(f'{kind}: queued #{jid}')
        t._send_lines(out or ['No devices configured.'])
        return True
    if command in ('pending','security','reboots'):
        condition = {'pending':'pending_count > 0','security':'security_count > 0','reboots':'reboot_required = 1'}[command]
        rows = db.q('SELECT name,pending_count,security_count,last_check FROM linux_hosts WHERE '+condition+' ORDER BY name')
        lines = [f'{t.esc(r["name"])}: {r["pending_count"] if r["pending_count"] is not None else "?"} patches, {r["security_count"] if r["security_count"] is not None else "?"} security; checked {t.esc(r["last_check"] or "never")}' for r in rows]
    elif command in ('jobs','history','failed'):
        where, args = '', ()
        if command == 'jobs': where = " WHERE status IN ('running','queued')"
        elif command == 'failed': where = " WHERE status='failed'"
        elif target:
            if not target.lstrip('#').isdigit():
                t.send('Use /history or /history #JOB. Per-server history is not indexed.')
                return True
            where, args = ' WHERE id=?', (int(target.lstrip('#')),)
        rows = db.q('SELECT id,title,status,created FROM jobs'+where+' ORDER BY id DESC LIMIT 20', args)
        lines = [f'#{r["id"]} {t.esc(r["title"])} - {t.esc(r["status"])} ({t.esc(timezones.display(r["created"]))})' for r in rows]
    elif command == 'health':
        lines = ['<b>Cached status counts</b>']
        for table, label in [('linux_hosts','Linux'),('mikrotik_devices','Routers')]:
            lines.append(label + ': ' + (', '.join(f'{t.esc(r["status"])}: {r["n"]}' for r in db.q('SELECT status,COUNT(*) AS n FROM '+table+' GROUP BY status')) or 'none'))
    elif command == 'routers':
        lines = [f'{t.esc(r["name"])}: {t.esc(r["status"])} | {t.esc(r["installed"] or "?")} → {t.esc(r["latest"] or "?")}' for r in db.q('SELECT name,status,installed,latest FROM mikrotik_devices ORDER BY name')]
    elif command == 'approvals':
        lines = [f'#{r["id"]} {t.esc(r["title"])}' for r in db.q("SELECT id,title FROM approvals WHERE status='pending' ORDER BY id")]
    elif command == 'containers':
        lines = [f'{t.esc(r["host"])} / {t.esc(r["name"])} - {"enabled" if r["update_enabled"] else "disabled"}' for r in db.q("SELECT h.name AS host,c.name,c.update_enabled FROM containers c JOIN linux_hosts h ON h.id=c.host_id WHERE c.update_status='outdated' ORDER BY h.name,c.name")]
    t._send_lines(lines or ['No matching records in cached data.'])
    return True
