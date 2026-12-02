"""Restart-applied host listener settings; no Docker privileges required."""
import json
import os
import socket
import sqlite3
from pathlib import Path

from .config import DB_PATH

ACTIVE = Path('/tmp/patchpilot-web-listener.json')


def port_number(value):
    if type(value) is not int or not 1 <= value <= 65535:
        raise ValueError('Port must be an integer from 1 to 65535')
    return value


def saved_port():
    if os.environ.get('PATCHPILOT_WEB_USE_ENV') == '1':
        return None
    if not DB_PATH.is_file():
        return None
    with sqlite3.connect(f'file:{DB_PATH}?mode=ro',uri=True,timeout=3) as conn:
        row = conn.execute("SELECT value FROM settings WHERE key='web_listener_port'").fetchone()
    value = json.loads(row[0]) if row else None
    return None if value is None else port_number(value)


def preflight(bind, port):
    family = socket.AF_INET6 if ':' in bind else socket.AF_INET
    with socket.socket(family,socket.SOCK_STREAM) as sock:
        sock.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
        sock.bind((bind,port))


def choose_port(bind, fallback, controller):
    """Use requested port only after a bind check and matching controller update."""
    fallback = port_number(fallback)
    notice = ''
    try:
        requested = saved_port()
    except (OSError, ValueError, sqlite3.Error):
        requested = None
        notice = 'Could not read saved listener preference; using deployment port.'
    if requested is not None and requested != fallback:
        try:
            preflight(bind,requested)
            controller(requested)
            return requested, ''
        except (OSError, ValueError):
            notice = 'Requested listener port or firewall update failed; using deployment fallback port.'
    preflight(bind,fallback)
    # Startup without an optional controller remains supported, but if it is
    # present and older than the application do not send a new write operation.
    try:
        controller(fallback)
    except (OSError,ValueError):
        notice = (notice+' ' if notice else '')+'Controller could not synchronize listener rules; inspect host access policies.'
    return fallback,notice


def record_active(port, notice):
    tmp = ACTIVE.with_suffix('.tmp')
    with open(tmp,'w',opener=lambda p,f:os.open(p,f,0o600)) as out:
        json.dump({'port':port_number(port),'notice':notice},out)
    os.replace(tmp,ACTIVE)


def active_port(fallback):
    try:
        return port_number(json.loads(ACTIVE.read_text())['port'])
    except (OSError,KeyError,ValueError,TypeError):
        return port_number(fallback)
