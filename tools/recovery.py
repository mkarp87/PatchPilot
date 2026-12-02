#!/usr/bin/env python3
"""Offline portable PatchPilot data backup/restore (standard library only)."""
import argparse
import os
from pathlib import Path, PurePosixPath
import shutil
import sqlite3
import subprocess
import tarfile
import tempfile
from datetime import datetime, timezone

REQUIRED = ('patchpilot.db', 'secret.key', 'session.key', 'keys/id_ed25519', 'keys/id_ed25519.pub')


def validate(data):
    for name in REQUIRED:
        p = data / name
        if not p.is_file() or not p.stat().st_size:
            raise ValueError(f'Missing or empty required file: {name}')
    with sqlite3.connect(f'{(data / "patchpilot.db").as_uri()}?mode=ro', uri=True) as db:
        if db.execute('PRAGMA quick_check').fetchall() != [('ok',)]:
            raise ValueError('SQLite integrity check failed')
        db.execute('SELECT key FROM settings LIMIT 1').fetchall()


def stopped(root):
    result = subprocess.run(['docker', 'compose', 'ps', '--status', 'running', '-q'], cwd=root,
                            check=True, capture_output=True, text=True)
    if result.stdout.strip():
        raise ValueError('Stop PatchPilot with docker compose stop before backup or restore')


def backup(root, archive, include_router_backups=False):
    data = root / 'data'
    if data.is_symlink() or not data.is_dir():
        raise ValueError('Expected a real data directory')
    if archive.is_relative_to(data):
        raise ValueError('Archive must be outside data directory')
    validate(data)
    with os.fdopen(os.open(archive, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), 'wb') as out:
        try:
            with tarfile.open(fileobj=out, mode='w:gz') as tar:
                for p in sorted(data.rglob('*')):
                    rel = p.relative_to(data)
                    if rel.parts[0] == 'runner' or (rel.parts[0] == 'router-backups' and not include_router_backups):
                        continue
                    if p.is_symlink() or not (p.is_file() or p.is_dir()):
                        raise ValueError(f'Unsupported file type: {p}')
                    tar.add(p, arcname=str(PurePosixPath('data') / rel.as_posix()), recursive=False)
        except BaseException:
            archive.unlink()
            raise


def restore(root, archive):
    data = root / 'data'
    if data.is_symlink() or (data.exists() and not data.is_dir()):
        raise ValueError('Expected a real data directory')
    with tempfile.TemporaryDirectory(prefix='.restore-', dir=root) as tmp:
        stage = Path(tmp) / 'data'
        stage.mkdir(mode=0o700)
        with tarfile.open(archive, 'r:gz') as tar:
            seen = set()
            for m in tar:
                path = PurePosixPath(m.name)
                if path.is_absolute() or '..' in path.parts or len(path.parts) < 2 or path.parts[0] != 'data' or not (m.isfile() or m.isdir()) or path in seen:
                    raise ValueError(f'Unsafe or duplicate archive entry: {m.name}')
                seen.add(path)
                dest = stage.joinpath(*path.parts[1:])
                if m.isdir():
                    dest.mkdir(parents=True, exist_ok=True, mode=0o700)
                else:
                    dest.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
                    with tar.extractfile(m) as src, dest.open('xb') as out:
                        shutil.copyfileobj(src, out)
                    dest.chmod(0o600)
        validate(stage)
        old = None
        if data.exists():
            old = root / ('data-before-restore-' + datetime.now(timezone.utc).strftime('%Y%m%d-%H%M%S-%f'))
            data.rename(old)
        try:
            stage.rename(data)
        except BaseException:
            if old is not None:
                old.rename(data)
            raise
        return old


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=['backup', 'restore'])
    parser.add_argument('archive', type=Path)
    parser.add_argument('--include-router-backups', action='store_true')
    args = parser.parse_args()
    root = Path(__file__).resolve().parent.parent
    archive = args.archive.expanduser().resolve()
    try:
        stopped(root)
        if args.action == 'backup':
            backup(root, archive, args.include_router_backups)
            print(f'Backup saved: {archive}')
        else:
            if archive.is_relative_to(root / 'data'):
                raise ValueError('Move archive outside data before restoring')
            old = restore(root, archive)
            print(f'Restored data. Previous data: {old or "none"}')
    except (OSError, ValueError, sqlite3.Error, tarfile.TarError, subprocess.CalledProcessError) as exc:
        parser.exit(1, f'Recovery failed: {exc}\n')


if __name__ == '__main__':
    main()
