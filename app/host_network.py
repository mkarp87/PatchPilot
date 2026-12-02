"""Client for optional restricted host-side controller."""
import json
import os
import socket


def call(op, **kwargs):
    if os.environ.get('PATCHPILOT_NETWORK_MODE') != 'host':
        raise ValueError('Host networking is required')
    try:
        with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as client:
            client.settimeout(120 if op == "route_apply_all" else 25)
            client.connect('/run/patchpilot-network/control.sock')
            client.sendall(json.dumps({'op':op,**kwargs}).encode()+b'\n')
            with client.makefile('rb') as f:
                result = json.loads(f.readline(262144))
    except (OSError,ValueError) as exc:
        detail = type(exc).__name__
        if isinstance(exc, OSError) and exc.errno is not None:
            detail += f' (errno {exc.errno})'
        raise ValueError(f'Host network controller unavailable: {detail}; check service and socket mount') from None
    if not result.get('ok'):
        raise ValueError(result.get('error','Host network operation failed'))
    return result


def status():
    try:
        result = call('status')
        from .version import VERSION
        if result.get('version') != VERSION:
            result['error'] = f'Host controller version mismatch: installed {result.get("version", "unknown")}, expected {VERSION}; update and restart controller'
        return result
    except ValueError as e:
        return {'error':str(e)}
