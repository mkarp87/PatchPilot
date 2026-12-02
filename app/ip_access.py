"""Request-local IP authentication, never a persistent login session."""
import ipaddress
import re


def parse_allowlist(value):
    nets = [ipaddress.ip_network(s, strict=True) for s in re.split(r'[,\s]+', value.strip()) if s]
    if any(n.prefixlen == 0 for n in nets):
        raise ValueError('Default routes are not allowed')
    return nets


def allowed(host, value):
    try:
        addr = ipaddress.ip_address(host)
        if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped:
            addr = addr.ipv4_mapped
        return any(addr in n for n in parse_allowlist(value))
    except (ValueError, TypeError, AttributeError):
        return False
