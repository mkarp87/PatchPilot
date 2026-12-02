"""Management route inventory. Host networking stays outside the web process."""
import ipaddress
import itertools
import os
import threading
import json
import re
import socket
import subprocess
import shlex
from . import db


def parse_profiles(text):
    """Each line: destination | router-visible source CIDRs | interface | gateway | scope."""
    rows = []
    seen = set()
    for n, line in enumerate(text.splitlines(), 1):
        if not line.strip() or line.lstrip().startswith('#'):
            continue
        try:
            parts = [x.strip() for x in line.split('|')]
            if len(parts) == 4 and parts[-1] in ('host', 'container'):
                dest, gateway, iface, scope = parts
                sources = ''
            else:
                if len(parts) == 4:
                    parts.append('host')  # legacy source-first format
                dest, sources, iface, gateway, scope = parts
            if scope not in ('host', 'container'):
                raise ValueError()
            net = ipaddress.ip_network(dest, strict=True)
            if net.prefixlen == 0 or net.is_loopback or net.is_multicast or net.is_link_local or str(net) in seen:
                raise ValueError()
            src = [ipaddress.ip_network(s.strip(), strict=False) for s in sources.split(',') if s.strip()]
            if any(s.prefixlen == 0 or s.version != net.version or s.is_multicast or s.is_loopback for s in src):
                raise ValueError()
            if not re.fullmatch(r'[a-zA-Z0-9][a-zA-Z0-9_.-]{0,14}', iface) or iface == 'lo':
                raise ValueError()
            gw = ipaddress.ip_address(gateway) if gateway else None
            if gw and (gw.version != net.version or gw.is_unspecified or gw.is_multicast or gw.is_loopback):
                raise ValueError()
            seen.add(str(net))
            rows.append(dict(destination=str(net), sources=','.join(map(str,src)), interface=iface, gateway=str(gw) if gw else '', scope=scope))
        except ValueError:
            raise ValueError(f'Invalid management profile on line {n}: use destination | gateway | interface | host or container; optional source-first five-column format') from None
    return rows


def profiles():
    return db.get_setting('management_profiles', [])


def source_for(address, fallback):
    rows = profiles()
    if not rows:
        return fallback
    # Resolve all addresses, never select a profile for a mixed DNS result.
    try:
        ips = {ipaddress.ip_address(r[4][0]) for r in socket.getaddrinfo(address, None, type=socket.SOCK_STREAM)}
    except (OSError, ValueError):
        return fallback
    matches = []
    for ip in ips:
        candidates = [(ipaddress.ip_network(r['destination']).prefixlen, r['sources']) for r in rows if r.get('sources') and ip in ipaddress.ip_network(r['destination'])]
        matches.append(max(candidates)[1] if candidates else fallback)
    if len(set(matches)) != 1:
        raise ValueError('DNS resolves across management profiles; use a specific router IP')
    return matches[0] if matches else fallback


def host_route_commands(rows):
    commands = []
    for r in rows:
        # Blank gateway means directly connected: do not add a route over an existing connected subnet.
        if r['gateway'] and r.get('scope', 'host') == 'host':
            family = '-6' if ':' in r['destination'] else '-4'
            args = ['sudo', 'ip', family, 'route', 'add', r['destination'], 'via', r['gateway'], 'dev', r['interface']]
            commands.append(shlex.join(args))
    return commands


def host_network():
    # Explicit deployment mode. The host Compose file drops NET_ADMIN as well.
    return os.environ.get('PATCHPILOT_NETWORK_MODE') == 'host'


def inspect():
    """Read the current namespace, including every routing table and policy rules."""
    result = {}
    for key, args in [('interfaces', ['ip','-br','address','show']),
                      ('routes', ['ip','-4','route','show','table','all']),
                      ('routes6', ['ip','-6','route','show','table','all']),
                      ('rules', ['ip','-4','rule','show']),
                      ('rules6', ['ip','-6','rule','show'])]:
        try:
            p = subprocess.run(args, capture_output=True, text=True, timeout=3, check=True)
            result[key] = p.stdout.strip() or '(none)'
        except (OSError, subprocess.SubprocessError):
            result[key] = '(unavailable)'
    for key, path in [('forward4', '/proc/sys/net/ipv4/ip_forward'),
                      ('forward6', '/proc/sys/net/ipv6/conf/all/forwarding')]:
        try:
            with open(path) as f:
                result[key] = {'0':'disabled','1':'enabled'}.get(f.read().strip(), 'unknown')
        except OSError:
            result[key] = 'unknown'
    return result


def route_to(peer):
    """Describe kernel route selection without changing it or guessing post-NAT sources."""
    address = ipaddress.ip_address(peer)
    try:
        p = subprocess.run(['ip', '-6' if address.version == 6 else '-4', 'route', 'get', str(address)], capture_output=True, text=True, timeout=3, check=True)
        return ' '.join(p.stdout.split())[:500]
    except (OSError, subprocess.SubprocessError):
        return ''


def plan_status(rows):
    """Compare saved intentions to actual main-table routes; never claim host visibility in bridge mode."""
    result = []
    tables = {}
    for row in rows:
        item = dict(row)
        if host_network() != (row.get('scope', 'host') == 'host'):
            item['status'] = 'Outside current network namespace'
        else:
            try:
                family = _family(row)
                if family not in tables:
                    tables[family] = _kernel_routes(row)
                net = ipaddress.ip_network(row['destination'])
                same = [r for r in tables[family] if r.get('dst', 'default') != 'default' and ipaddress.ip_network(r['dst'], strict=False) == net]
                exact = any((r.get('gateway') or '') == row['gateway'] and r.get('dev') == row['interface'] for r in same)
                item['status'] = 'Present' if exact else ('Different route exists' if same else 'Not installed')
            except (ValueError, OSError, TypeError, KeyError):
                item['status'] = 'Unable to inspect'
        result.append(item)
    return result


def parse_isolation(text):
    names = list(dict.fromkeys(x for x in re.split(r'[,\s]+', text.strip()) if x))
    if names and not 2 <= len(names) <= 16:
        raise ValueError('Select 2 to 16 distinct interfaces, or leave blank for no isolation plan')
    if any(not re.fullmatch(r'[a-zA-Z0-9][a-zA-Z0-9_.-]{0,14}', n) or n == 'lo' for n in names):
        raise ValueError('Invalid isolation interface name')
    return names


def isolation_rules(names):
    names = parse_isolation(' '.join(names))
    if not names:
        return ''
    # Atomic replacement of only the dedicated table; no global ruleset flush.
    rules = ['# PatchPilot plan: review on host before applying.',
             'add table inet patchpilot_isolation', 'delete table inet patchpilot_isolation',
             'table inet patchpilot_isolation {',
             '  chain segment_forward {',
             '    type filter hook forward priority -10; policy accept;']
    for a, b in itertools.permutations(names, 2):
        rules.append(f'    iifname "{a}" oifname "{b}" counter drop')
    return '\n'.join(rules + ['  }', '}', ''])


# A private route protocol number marks the routes installed by this application.
# The exact route tuple must also exist in the database before deletion is allowed.
ROUTE_PROTO = '242'
_route_lock = threading.Lock()


def route_writes_enabled():
    return not host_network() and os.environ.get('PATCHPILOT_MANAGE_CONTAINER_ROUTES') == '1'


def _ip(args):
    try:
        p = subprocess.run(['ip', *args], capture_output=True, text=True, timeout=5, check=True)
        return p.stdout
    except (OSError, subprocess.SubprocessError):
        raise ValueError('Container route command failed; verify interface, gateway and NET_ADMIN permission') from None


def _family(row):
    return '-6' if ':' in row['destination'] else '-4'


def _kernel_routes(row):
    return json.loads(_ip(['-j', _family(row), 'route', 'show', 'table', 'main']))


def _owned(route, row):
    return (route.get('dst') not in (None, 'default') and ipaddress.ip_network(route['dst'], strict=False) == ipaddress.ip_network(row['destination']) and route.get('gateway') == row['gateway']
            and route.get('dev') == row['interface'] and str(route.get('protocol')) == ROUTE_PROTO)


def _route_args(action, row):
    return [_family(row), 'route', action, row['destination'], 'via', row['gateway'], 'dev', row['interface'], 'proto', ROUTE_PROTO, 'table', 'main']


def _add(row, already_recorded=False):
    if not row['gateway']:
        raise ValueError('Container routes require an explicit gateway; directly connected networks need no route')
    net = ipaddress.ip_network(row['destination'])
    for r in _kernel_routes(row):
        if already_recorded and _owned(r, row):
            return
        dst = r.get('dst', 'default')
        if dst != 'default' and ipaddress.ip_network(dst, strict=False).overlaps(net):
            raise ValueError('Route overlaps an existing container route; existing routes are never replaced')
    _ip(_route_args('add', row))
    if not any(_owned(r, row) for r in _kernel_routes(row)):
        raise ValueError('Route addition could not be verified; inspect container routes')


def installed_routes():
    return db.get_setting('management_container_routes', [])


def change_route(destination, action):
    if not route_writes_enabled():
        raise ValueError('Container route writes disabled; opt in only for an isolated container network namespace')
    with _route_lock:
        _change_route(destination, action)


def _change_route(destination, action):
    saved = installed_routes()
    existing = next((r for r in saved if r['destination'] == destination), None)
    if action == 'add':
        row = next((r for r in profiles() if r['destination'] == destination), None)
        if not row or row.get('scope', 'host') != 'container':
            raise ValueError('Select a container-scoped management profile')
        if existing and existing != row:
            raise ValueError('Remove the old container route before applying the changed profile')
        _add(row, bool(existing))
        if not existing:
            db.set_setting('management_container_routes', saved + [row])
    elif action == 'remove':
        if not existing:
            raise ValueError('Route is not recorded as PatchPilot-managed')
        if any(_owned(r, existing) for r in _kernel_routes(existing)):
            _ip(_route_args('del', existing))
            if any(_owned(r, existing) for r in _kernel_routes(existing)):
                raise ValueError('Route removal could not be verified')
        db.set_setting('management_container_routes', [r for r in saved if r != existing])
    else:
        raise ValueError('Invalid route action')


def restore_routes():
    if not route_writes_enabled():
        return
    errors = []
    for row in installed_routes():
        try:
            _add(row, True)
        except (ValueError, OSError) as exc:
            errors.append(f"{row['destination']}: {exc}")
    db.set_setting('management_route_errors', errors)
