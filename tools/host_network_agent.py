#!/usr/bin/env python3
"""Restricted, local-only host network controller. No shell or arbitrary commands."""
import ipaddress
import json
import os
import re
import socketserver
import subprocess
import time
import shutil
from pathlib import Path

CONFIG = Path('/etc/patchpilot/host-network.json')
STATE = Path('/var/lib/patchpilot-network/state.json')
SOCKET = '/run/patchpilot-network/control.sock'
PROTO = '242'
VERSION = '2.0.2'
RESTORE_ERRORS = {}


def ip(*args):
    result = subprocess.run(['ip', *args], text=True, capture_output=True, timeout=8)
    if result.returncode:
        raise ValueError(result.stderr.strip()[:300] or 'ip command failed')
    return result.stdout


def read_config():
    return json.loads(CONFIG.read_text())


def read_state():
    state = json.loads(STATE.read_text()) if STATE.exists() else {}
    for key, default in [('routes', []), ('addresses', []), ('ipv6', {}), ('access', {}), ('dhcp_suppress', {}), ('global_ipv6', None)]:
        state.setdefault(key, default)
    return state


def save_state(state):
    STATE.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    tmp = STATE.with_suffix('.tmp')
    with open(tmp, 'w', opener=lambda p, f: os.open(p, f, 0o600)) as f:
        json.dump(state, f, indent=2)
        f.flush()
        os.fsync(f.fileno())
    if STATE.exists():
        previous = STATE.with_suffix('.previous.json')
        backup_tmp = previous.with_suffix('.tmp')
        with open(backup_tmp, 'wb', opener=lambda p, f: os.open(p, f, 0o600)) as f:
            f.write(STATE.read_bytes()); f.flush(); os.fsync(f.fileno())
        os.replace(backup_tmp, previous)
    os.replace(tmp, STATE)
    fd = os.open(STATE.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def interface(name, cfg, protect_default=True, allow_lan=False):
    if not isinstance(name, str) or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,14}', name) or name == 'lo' or (name == cfg['lan_interface'] and not allow_lan) or (name != cfg['lan_interface'] and name not in cfg['management_interfaces']):
        raise ValueError('Interface is not explicitly authorized for management')
    links = json.loads(ip('-j', 'link', 'show', 'dev', name))
    if not links:
        raise ValueError('Interface does not exist')
    # Never change an interface carrying any default route.
    for family in (('-4', '-6') if protect_default else ()):
        if any(r.get('dev') == name or any(n.get('dev') == name for n in r.get('nexthops', [])) for r in json.loads(ip('-j', family, 'route', 'show', 'table', 'all', 'default'))):
            raise ValueError('Interface carries a default route')
    return name


def route(row, cfg):
    name = interface(row['interface'], cfg, protect_default=False)
    net = ipaddress.IPv4Network(row['destination'], strict=True)
    gw = ipaddress.IPv4Address(row['gateway'])
    if net.prefixlen == 0 or net.is_loopback or net.is_multicast or net.is_link_local or net.is_unspecified or gw.is_unspecified or gw.is_loopback or gw.is_multicast or gw.is_link_local:
        raise ValueError('Invalid IPv4 management route')
    lan = cfg['lan_interface']
    for a in json.loads(ip('-j', '-4', 'address', 'show', 'dev', lan)):
        for item in a.get('addr_info', []):
            if item.get('family') == 'inet' and net.overlaps(ipaddress.IPv4Network(f"{item['local']}/{item['prefixlen']}", strict=False)):
                raise ValueError('Route overlaps protected LAN')
    return {'destination':str(net), 'gateway':str(gw), 'interface':name}


def routes():
    return json.loads(ip('-j', '-N', '-4', 'route', 'show', 'table', 'main'))


def same_route(row, r):
    if r.get('dst') in (None, 'default'):
        return False
    return (ipaddress.IPv4Network(r['dst'], strict=False) == ipaddress.IPv4Network(row['destination'])
            and r.get('gateway') == row['gateway'] and r.get('dev') == row['interface'])


def matching(row, r):
    return same_route(row,r) and str(r.get('protocol')) == PROTO


def apply_route(row, state, remove=False):
    saved = state['routes']
    existing = next((r for r in saved if r['destination'] == row['destination']), None)
    args = [row['destination'], 'via', row['gateway'], 'dev', row['interface'], 'proto', PROTO, 'table', 'main']
    installed_now = False
    removed_now = False
    if remove:
        if existing != row:
            raise ValueError('Route is not owned by PatchPilot')
        if any(matching(row,r) for r in routes()):
            ip('-4','route','del',*args)
            removed_now = True
        if any(matching(row,r) for r in routes()):
            raise ValueError('Route removal not verified')
        saved.remove(row)
    else:
        if existing and existing != row:
            raise ValueError('Remove previous route before changing it')
        if not (existing and any(matching(row,r) for r in routes())):
            net = ipaddress.IPv4Network(row['destination'])
            live = routes()
            if any(same_route(row,r) for r in live):
                if not existing:
                    saved.append(row)
                    save_state(state)
                return
            if any(r.get('dst','default') != 'default' and net.overlaps(ipaddress.IPv4Network(r['dst'], strict=False)) for r in live):
                raise ValueError('Overlapping existing route; no route replaced')
            ip('-4','route','add',*args)
            installed_now = True
            if not any(matching(row,r) for r in routes()):
                # A successful command without matching readback is not success.
                raise ValueError('Route installation not verified; inspect live route before retrying')
        if not existing:
            saved.append(row)
        else:
            return
    try:
        save_state(state)
    except OSError as exc:
        if installed_now:
            try:
                ip('-4','route','del',*args)
                if any(matching(row,r) for r in routes()):
                    raise ValueError('route still present')
            except Exception:
                raise ValueError('Persistence failed and route rollback was not verified; inspect host') from None
        if removed_now:
            try:
                ip('-4','route','add',*args)
                if not any(matching(row,r) for r in routes()):
                    raise ValueError('route not restored')
            except Exception:
                raise ValueError('Persistence failed and route removal rollback was not verified; inspect host') from None
        raise ValueError('Persistent route state could not be written: '+str(exc)[:180]) from None


def address(row, cfg, state, remove=False):
    name = interface(row['interface'], cfg)
    addr = ipaddress.IPv4Interface(row['address'])
    if addr.ip.is_unspecified or addr.ip.is_loopback or addr.ip.is_multicast or addr.ip.is_link_local or addr.network.prefixlen == 0 or (addr.network.prefixlen < 31 and addr.ip in (addr.network.network_address, addr.network.broadcast_address)):
        raise ValueError('Invalid management address')
    row = {'interface': name, 'address': str(addr)}
    all_links = json.loads(ip('-j','-4','address','show'))
    present = any(a['ifname']==name and any(x.get('local')==str(addr.ip) and x.get('prefixlen')==addr.network.prefixlen for x in a.get('addr_info',[])) for a in all_links)
    if remove:
        if row not in state['addresses']:
            raise ValueError('Address is not owned by PatchPilot')
        if any(r['interface']==name and ipaddress.IPv4Address(r['gateway']) in addr.network for r in state['routes']):
            raise ValueError('Remove dependent routes first')
        if present:
            ip('-4','address','del',str(addr),'dev',name)
        state['addresses'].remove(row)
    else:
        if present and row not in state['addresses']:
            raise ValueError('Address already exists outside PatchPilot ownership')
        if not present:
            for link in all_links:
                for x in link.get('addr_info', []):
                    if x.get('family') == 'inet' and addr.network.overlaps(ipaddress.IPv4Network(f"{x['local']}/{x['prefixlen']}",strict=False)):
                        raise ValueError('Address overlaps existing interface network')
            ip('-4','address','add',str(addr),'dev',name)
        if row not in state['addresses']:
            state['addresses'].append(row)
        else:
            return
    save_state(state)


def ipv6(name, disabled, cfg, state):
    interface(name,cfg,protect_default=False,allow_lan=True)
    if type(disabled) is not bool:
        raise ValueError('Invalid IPv6 setting')
    p = Path('/proc/sys/net/ipv6/conf') / name / 'disable_ipv6'
    if state.get('global_ipv6') and not disabled:
        raise ValueError('Release global IPv6 disable policy before enabling an interface')
    previous = p.read_text().strip()
    if previous != ('1' if disabled else '0'):
        p.write_text('1' if disabled else '0')
    if p.read_text().strip() != ('1' if disabled else '0'):
        raise ValueError('IPv6 setting not verified')
    if state['ipv6'].get(name) != disabled:
        state['ipv6'][name] = disabled
        try:
            save_state(state)
        except OSError:
            p.write_text(previous)
            if p.read_text().strip() != previous:
                raise ValueError('IPv6 persistence and rollback failed; inspect host') from None
            raise ValueError('IPv6 persistence failed; previous setting restored') from None


def ipv6_snapshot():
    root = Path('/proc/sys/net/ipv6/conf')
    return {p.name:(p/'disable_ipv6').read_text().strip()
            for p in root.iterdir() if p.name != 'all' and (p/'disable_ipv6').exists()}


def write_ipv6_snapshot(values):
    root = Path('/proc/sys/net/ipv6/conf')
    # Restore new-interface default first, then existing interfaces individually.
    for name in sorted(values, key=lambda n: (n != 'default', n)):
        if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,14}', name) or name == 'all' or values[name] not in ('0','1'):
            raise ValueError('Invalid IPv6 snapshot')
        path = root/name/'disable_ipv6'
        if path.exists() and path.read_text().strip() != values[name]:
            path.write_text(values[name])
            if path.read_text().strip() != values[name]:
                raise ValueError('IPv6 change not verified on '+name)


def global_ipv6(disabled, state):
    if type(disabled) is not bool:
        raise ValueError('Invalid global IPv6 policy')
    before = ipv6_snapshot()
    if 'default' not in before:
        raise ValueError('Host does not expose IPv6 controls')
    previous = state.get('global_ipv6')
    if not disabled and previous is None:
        return
    try:
        if disabled:
            write_ipv6_snapshot({name:'1' for name in before})
            if any(v != '1' for v in ipv6_snapshot().values()):
                raise ValueError('Global IPv6 disable not verified')
            if previous is None:
                state['global_ipv6'] = before
                save_state(state)
        else:
            # Restore the pre-policy values, not a blanket enable on every link.
            restored = {name:previous.get(name, previous['default']) for name in before}
            restored.update({n:'1' if d else '0' for n,d in state['ipv6'].items() if n in before})
            write_ipv6_snapshot(restored)
            state['global_ipv6'] = None
            save_state(state)
    except Exception:
        try:
            write_ipv6_snapshot(before)
        except Exception:
            raise ValueError('Global IPv6 change failed; rollback not verified. Use console.') from None
        raise


def dhcp_defaults(name):
    return [r for r in routes() if r.get('dst') == 'default' and r.get('dev') == name
            and str(r.get('protocol')) in ('16','dhcp')]


def suppress_dhcp_defaults(name, cfg):
    interface(name,cfg,protect_default=False)
    defaults = dhcp_defaults(name)
    if not defaults:
        return []
    # Never remove the only default path, a static default, or a multipath route.
    if not any(r.get('dst')=='default' and r.get('dev')==cfg['lan_interface']
               and r.get('gateway') and 'linkdown' not in r.get('flags',[]) for r in routes()):
        raise ValueError('No usable protected LAN default route; DHCP gateway suppression refused')
    args_list = []
    for row in defaults:
        if row.get('nexthops') or not row.get('gateway') or row.get('type','unicast') not in ('unicast','1'):
            raise ValueError('Complex DHCP default route must be managed through host network backend')
        gateway = str(ipaddress.IPv4Address(row['gateway']))
        args = ['default','via',gateway,'dev',name,'proto','dhcp','table','main']
        if 'metric' in row:
            metric = int(row['metric'])
            if not 0 <= metric <= 4294967295:
                raise ValueError('Invalid DHCP route metric')
            args.extend(['metric',str(metric)])
        args_list.append(args)
    removed = []
    try:
        for args in args_list:
            ip('-4','route','del',*args)
            removed.append(args)
        if dhcp_defaults(name):
            raise ValueError('DHCP default route suppression not verified')
    except Exception:
        restore_dhcp_defaults(removed)
        raise
    return removed


def restore_dhcp_defaults(removed):
    for args in removed:
        ip('-4','route','add',*args)


def dhcp_policy(name, suppress, cfg, state):
    interface(name,cfg,protect_default=False)
    if type(suppress) is not bool:
        raise ValueError('Invalid DHCP gateway policy')
    removed = suppress_dhcp_defaults(name,cfg) if suppress else []
    state['dhcp_suppress'][name] = suppress
    try:
        save_state(state)
    except OSError:
        try:
            restore_dhcp_defaults(removed)
        except Exception:
            raise ValueError('DHCP policy persistence failed; rollback not verified') from None
        raise ValueError('DHCP policy persistence failed; removed routes restored') from None


def firewall_rules(policies):
    lines = ['add table inet patchpilot_access', 'delete table inet patchpilot_access',
             'table inet patchpilot_access {', 'chain input { type filter hook input priority -10; policy accept;']
    for name, policy in sorted(policies.items()):
        if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,14}', name):
            raise ValueError('Invalid firewall interface')
        for key, port in [('web',policy['web_port']),('ssh',22)]:
            if not policy[key]:
                lines.append(f'iifname "{name}" tcp dport {int(port)} counter drop')
    return '\n'.join(lines+['}', '}',''])


def apply_firewall(policies):
    program = shutil.which('nft')
    if not program:
        raise ValueError('nftables is not installed on the host')
    rules = firewall_rules(policies)
    for args in (['-c','-f','-'], ['-f','-']):
        result = subprocess.run([program,*args],input=rules,text=True,capture_output=True,timeout=8)
        if result.returncode:
            raise ValueError(result.stderr.strip()[:300] or 'Firewall update failed')
    result = subprocess.run([program,'-j','list','table','inet','patchpilot_access'],capture_output=True,text=True,timeout=8)
    if result.returncode:
        raise ValueError('Firewall table readback failed')


def access(name,web,ssh,port,cfg,state):
    interface(name,cfg,protect_default=False)
    if type(web) is not bool or type(ssh) is not bool or type(port) is not int or not 1 <= port <= 65535:
        raise ValueError('Invalid access policy')
    policies = dict(state['access'])
    policies[name] = {'web':web,'ssh':ssh,'web_port':port}
    for nic in policies:
        interface(nic,cfg,protect_default=False)
    apply_firewall(policies)
    old = state['access']
    state['access'] = policies
    try:
        save_state(state)
    except OSError:
        apply_firewall(old)
        raise ValueError('Firewall persistence failed; previous managed policy restored') from None


def listener_port(port, cfg, state):
    if type(port) is not int or not 1 <= port <= 65535:
        raise ValueError('Invalid listener port')
    old = state['access']
    if not old or all(p['web_port']==port for p in old.values()):
        return
    policies = {name:dict(policy,web_port=port) for name,policy in old.items()}
    for name in policies:
        interface(name,cfg,protect_default=False)
    apply_firewall(policies)
    state['access'] = policies
    try:
        save_state(state)
    except OSError:
        apply_firewall(old)
        raise ValueError('Listener firewall update could not be persisted; previous rules restored') from None


def dispatch(req):
    cfg = read_config()
    state = read_state()
    op = req['op']
    if op == 'status':
        return {'version':VERSION, 'restore_errors':dict(RESTORE_ERRORS), 'firewall_available':bool(shutil.which('nft')), 'state':state, 'interfaces':cfg['management_interfaces'], 'lan':cfg['lan_interface'], 'global_ipv6_live':ipv6_snapshot(), 'default_routes':[r for r in routes() if r.get('dst')=='default'], 'live_ipv6': {n: (Path('/proc/sys/net/ipv6/conf') / n / 'disable_ipv6').read_text().strip() for n in [cfg['lan_interface'], *cfg['management_interfaces']] if (Path('/proc/sys/net/ipv6/conf') / n / 'disable_ipv6').exists()}}
    if op == 'route_apply_all':
        rows = req['rows']
        if not isinstance(rows,list) or len(rows)>100:
            raise ValueError('Maximum 100 routes')
        results = []
        for raw in rows:
            destination = str(raw.get('destination',''))[:80] if isinstance(raw,dict) else '(invalid)'
            try:
                row = route(raw,cfg)
                apply_route(row,read_state())
                results.append({'destination':row['destination'],'ok':True})
            except Exception as e:
                results.append({'destination':destination,'ok':False,'error':str(e)[:300]})
        return {'results':results,'state':read_state()}
    if op in ('route_add','route_remove'):
        apply_route(route(req['row'],cfg),state,op=='route_remove')
    elif op in ('address_add','address_remove'):
        address(req['row'],cfg,state,op=='address_remove')
    elif op == 'access':
        access(req['interface'],req['web'],req['ssh'],req['web_port'],cfg,state)
    elif op == 'ipv6':
        ipv6(req['interface'],req['disabled'],cfg,state)
    elif op == 'ipv6_global':
        global_ipv6(req['disabled'],state)
    elif op == 'dhcp_policy':
        dhcp_policy(req['interface'],req['suppress'],cfg,state)
    elif op == 'listener_port':
        listener_port(req['port'],cfg,state)
    else:
        raise ValueError('Unsupported operation')
    return {'state':state}


def restore():
    state = read_state()
    errors = {}
    for op, rows in [('address_add',state['addresses']),('route_add',state['routes'])]:
        for row in rows:
            key = op + ':' + row.get('destination',row.get('address',''))
            try:
                dispatch({'op':op,'row':row})
            except Exception as e:
                errors[key] = str(e)[:300]
    if state['global_ipv6'] is not None:
        try:
            global_ipv6(True,state)
        except Exception as e:
            errors['ipv6:global'] = str(e)[:300]
    for name, disabled in (state['ipv6'].items() if state['global_ipv6'] is None else []):
        try:
            dispatch({'op':'ipv6','interface':name,'disabled':disabled})
        except Exception as e:
            errors['ipv6:'+name] = str(e)[:300]
    for name, suppress in state['dhcp_suppress'].items():
        if suppress:
            try:
                suppress_dhcp_defaults(name,read_config())
            except Exception as e:
                errors['dhcp:'+name] = str(e)[:300]
    try:
        restore_access()
    except Exception as e:
        errors['access'] = str(e)[:300]
    if errors != RESTORE_ERRORS or not getattr(restore,'reported',False):
        print('Network reconciliation:',json.dumps(errors) if errors else 'all recorded settings verified',flush=True)
    restore.reported = True
    RESTORE_ERRORS.clear()
    RESTORE_ERRORS.update(errors)


def restore_access():
    state = read_state()
    if state['access']:
        cfg=read_config()
        for name in state['access']:
            interface(name,cfg,protect_default=False)
        program=shutil.which('nft')
        if not program:
            raise ValueError('nftables is not installed on the host')
        live=subprocess.run([program,'-j','list','table','inet','patchpilot_access'],capture_output=True,text=True,timeout=8)
        if live.returncode or not getattr(restore_access,'verified',False):
            apply_firewall(state['access'])
            restore_access.verified=True


class Handler(socketserver.StreamRequestHandler):
    def handle(self):
        self.request.settimeout(10)
        try:
            raw = self.rfile.readline(65537)
            if len(raw)>65536:
                raise ValueError('Request too large')
            result = dispatch(json.loads(raw))
            print('Host network operation:',json.loads(raw).get('op'),flush=True)
            response = {'ok':True, **result}
        except Exception as e:
            print('Host network operation failed:',str(e)[:400],flush=True)
            response = {'ok':False,'error':str(e)[:400]}
        self.wfile.write(json.dumps(response).encode()+b'\n')


if __name__ == '__main__':
    os.umask(0o077)
    if not STATE.exists():
        save_state(read_state())
    Path(SOCKET).unlink(missing_ok=True)
    with socketserver.UnixStreamServer(SOCKET, Handler) as server:
        os.chmod(SOCKET,0o600)
        server.timeout = 1
        last = 0
        while True:
            server.handle_request()
            if time.monotonic()-last >= 30:
                try:
                    restore()
                except Exception as e:
                    print('Network reconciliation failed:',str(e)[:300],flush=True)
                last = time.monotonic()
