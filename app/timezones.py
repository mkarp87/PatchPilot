"""Application wall-clock time; persisted event timestamps remain UTC."""
import os
from datetime import datetime, timezone
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError, available_timezones
from . import db


def choices():
    return sorted(z for z in available_timezones() if not z.startswith(('posix/', 'right/')))


def current():
    for name in (db.get_setting('timezone'), os.environ.get('TZ'), 'UTC'):
        if isinstance(name, str) and name:
            try:
                return ZoneInfo(name)
            except (ZoneInfoNotFoundError, ValueError):
                pass
    return ZoneInfo('UTC')


def local(value=None):
    zone = current()
    if value is None:
        return datetime.now(zone)
    if isinstance(value, (int, float)):
        return datetime.fromtimestamp(value, zone)
    if isinstance(value, str):
        value = datetime.fromisoformat(value.replace(' UTC', '+00:00').replace('Z', '+00:00'))
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.astimezone(zone)


def display(value):
    if not value:
        return 'Never'
    try:
        return local(value).strftime('%Y-%m-%d %H:%M:%S %Z')
    except (ValueError, TypeError, AttributeError):
        return str(value)
