"""Host listener with a specific bind address and scoped controller policy synchronization."""
import http.client
import json
from .version import VERSION
import ipaddress
import os
import sys
from . import listener_settings


def bind_address():
    value = os.environ.get('PATCHPILOT_WEB_BIND', '')
    try:
        addr = ipaddress.ip_address(value)
    except ValueError:
        raise SystemExit('Host networking requires PATCHPILOT_WEB_BIND to be a specific LAN IP') from None
    if addr.is_unspecified or addr.is_multicast or addr.is_link_local or str(addr) == '255.255.255.255':
        raise SystemExit('Refusing wildcard, multicast, link-local or broadcast web listener')
    return str(addr)


def web_port():
    port = int(os.environ.get("PATCHPILOT_WEB_PORT", "8080"))
    if not 1 <= port <= 65535:
        raise SystemExit("Invalid PATCHPILOT_WEB_PORT")
    return port


def main():
    bind = bind_address()
    port = web_port()
    if '--healthcheck' in sys.argv:
        port = listener_settings.active_port(port)
        client = http.client.HTTPConnection(bind, port, timeout=3)
        try:
            client.request('GET', '/healthz')
            response = client.getresponse()
            if response.status != 200:
                return 1
            payload = json.loads(response.read(4096))
            return 0 if payload.get('ok') is True and payload.get('version') == VERSION else 1
        finally:
            client.close()
    def synchronize(port):
        from . import host_network
        status = host_network.status()
        if status.get('error'):
            raise ValueError(status['error'])
        host_network.call('listener_port',port=port)
    try:
        port, notice = listener_settings.choose_port(bind,port,synchronize)
    except OSError as exc:
        raise SystemExit('Cannot bind configured deployment address/port; inspect host listener conflicts') from exc
    listener_settings.record_active(port,notice)
    os.environ['PATCHPILOT_WEB_PORT'] = str(port)
    os.environ['PATCHPILOT_WEB_PORT_NOTICE'] = notice
    if notice:
        print(notice,flush=True)
    os.execvp('uvicorn', ['uvicorn', 'app.main:app', '--host', bind, '--port', str(port), '--workers', '1', '--no-proxy-headers'])


if __name__ == '__main__':
    sys.exit(main())
