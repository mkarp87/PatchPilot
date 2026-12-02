"""Read-only RouterOS v7 protocol baseline and convergence comparison."""
import re
import time
from collections import Counter

PROTOCOLS = {
    'bgp': ('/routing/bgp/session', ('established', 'uptime', 'remote.address', 'local.address', 'remote.as', 'name')),
    'ospf': ('/routing/ospf/neighbor', ('state', 'router-id', 'address', 'instance', 'interface')),
    'ipsec': ('/ip/ipsec/active-peers', ('state', 'remote-address', 'local-address', 'ph2-total')),
    'wireguard': ('/interface/wireguard/peers', ('interface', 'public-key', 'last-handshake', 'disabled', 'persistent-keepalive', 'rx')),
    'interfaces': ('/interface', ('name', 'running', 'disabled', 'dynamic', 'type')),
}
DEFAULTS = 'bgp,ospf,interfaces'

class HealthError(RuntimeError):
    pass


def truth(value):
    return str(value).lower() in ('yes', 'true', '1')


def age(value):
    s = str(value or '').strip()
    if s.isdigit():
        return int(s)
    if re.fullmatch(r'\d+:\d+:\d+', s):
        h, m, sec = map(int, s.split(':'))
        return h*3600 + m*60 + sec
    if not re.fullmatch(r'(?:\d+[wdhms])+', s):
        return None
    return sum(int(n)*{'w':604800,'d':86400,'h':3600,'m':60,'s':1}[u] for n,u in re.findall(r'(\d+)([wdhms])', s))


def _key(*values):
    return ' / '.join(str(v or '') for v in values)


def healthy(protocol, rows):
    """Return stable identities and state; do not use volatile session IDs."""
    result = []
    for r in rows:
        state = str(r.get('state', '')).lower()
        if protocol == 'bgp':
            if not (truth(r.get('established')) or age(r.get('uptime')) is not None and not r.get('established')):
                continue
            if not r.get('remote.address'):
                raise HealthError('BGP established session has no remote address')
            result.append((_key(r['remote.address'], r.get('local.address'), r.get('remote.as')), 'established'))
        elif protocol == 'ospf':
            if state not in ('full', '2-way', '2way'):
                continue
            if not r.get('router-id'):
                raise HealthError('OSPF neighbor has no router ID')
            result.append((_key(r['router-id'], r.get('address'), r.get('instance'), r.get('interface')), 'full' if state=='full' else '2-way'))
        elif protocol == 'ipsec':
            if state != 'established':
                continue
            if not r.get('remote-address'):
                raise HealthError('IPsec peer has no remote address')
            result.append((_key(r['remote-address'], r.get('local-address')), 'sa' if int(r.get('ph2-total') or 0)>0 else 'ike'))
        elif protocol == 'wireguard':
            # Idle/on-demand peers are intentionally excluded. Only keepalive peers
            # with evidence of traffic and a recent handshake form the baseline.
            a = age(r.get('last-handshake'))
            keepalive = age(r.get('persistent-keepalive'))
            if truth(r.get('disabled')) or not keepalive or a is None or a > 180 or not int(r.get('rx') or 0):
                continue
            if not r.get('public-key') or not r.get('interface'):
                raise HealthError('WireGuard peer identity missing')
            result.append((_key(r['interface'], r['public-key']), 'recent'))
        elif protocol == 'interfaces':
            if truth(r.get('running')) and not truth(r.get('disabled')) and not truth(r.get('dynamic')):
                if not r.get('name'):
                    raise HealthError('Running interface has no name')
                result.append((str(r['name']), 'running'))
    return sorted(result)


def snapshot(transport, selected):
    data = {}
    for p in selected:
        path, fields = PROTOCOLS[p]
        try:
            rows = transport.protocol_rows(path, fields)
            if not isinstance(rows, list) or any(not isinstance(r, dict) for r in rows):
                raise HealthError('unexpected response format')
            data[p] = healthy(p, rows)
        except Exception as exc:
            raise HealthError(f'{p}: unable to collect status ({exc})') from exc
    return data


def compare(before, after):
    problems = []
    for p, expected in before.items():
        actual = [tuple(x) for x in after.get(p, [])]
        # A full OSPF adjacency also satisfies a prior 2-way neighbor;
        # an IPsec SA also satisfies a previously IKE-only peer.
        remaining = Counter(actual)
        for identity, state in sorted(expected, key=lambda x: x[1] in ('2-way', 'ike')):
            options = [(identity, state)]
            if state == '2-way': options.append((identity, 'full'))
            if state == 'ike': options.append((identity, 'sa'))
            match = next((x for x in options if remaining[x]), None)
            if match:
                remaining[match] -= 1
            else:
                # Public keys are not secrets, but avoid logging full keys.
                label = identity.split(' / ')[0] + ' peer' if p == 'wireguard' else identity
                problems.append(f'{p}: {label} did not recover ({state})')
    return problems


def wait_recovery(before, capture, log, timeout=300, cancelled=lambda: False, clock=time.monotonic, sleep=time.sleep):
    deadline = clock() + timeout
    consecutive = 0
    while True:
        if cancelled():
            raise HealthError('protocol recovery check cancelled')
        try:
            after = capture()
            problems = compare(before, after)
        except HealthError as exc:
            problems = [str(exc)]
        consecutive = consecutive + 1 if not problems else 0
        if consecutive >= 2:
            log('  protocol recovery: two consecutive healthy samples')
            return after
        if problems:
            log('  waiting for protocol recovery: ' + '; '.join(problems)[:1000])
        if clock() >= deadline:
            raise HealthError('; '.join(problems) if problems else 'recovery not stable before timeout')
        sleep(min(15, max(0, deadline-clock())))
