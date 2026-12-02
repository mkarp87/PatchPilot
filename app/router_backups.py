"""Store pre-upgrade backup pairs on persistent storage, not router flash."""
import os
import secrets
from datetime import datetime, timezone
from pathlib import Path
import shutil

from .config import DATA_DIR


def archive(dev_id, transport, sftp, log, root=None):
    root = Path(root) if root is not None else DATA_DIR / 'router-backups'
    folder = root / str(int(dev_id))
    folder.mkdir(parents=True, exist_ok=True, mode=0o700)
    name = 'patchpilot-' + datetime.now(timezone.utc).strftime('%Y%m%d-%H%M%S-%f') + '-' + secrets.token_hex(4)
    pending = folder / (name + '.partial')
    pending.mkdir(mode=0o700)
    # Generate and transfer one file at a time to minimize peak flash usage.
    for ext in ('backup', 'rsc'):
        remote = f'{name}.{ext}'
        transport.backup_file(name, ext)
        expected = sftp.stat(remote).st_size
        local = pending / remote
        with local.open('xb') as out:
            os.chmod(local, 0o600)
            sftp.getfo(remote, out)
            out.flush()
            os.fsync(out.fileno())
        if expected <= 0 or local.stat().st_size != expected or sftp.stat(remote).st_size != expected:
            raise RuntimeError(f'Backup transfer size verification failed for {remote}')
        # Ensure the local directory entry is durable before deleting the remote copy.
        fd = os.open(pending, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
        sftp.remove(remote)
        log(f'  archived {remote} on server and removed router copy')
    complete = folder / name
    pending.rename(complete)
    fd = os.open(folder, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)
    # Only prune completed pairs; incomplete transfers remain for investigation.
    backups = sorted((p for p in folder.iterdir() if p.is_dir() and not p.is_symlink()
                      and p.name.startswith('patchpilot-') and not p.name.endswith('.partial')
                      and (p / (p.name + '.backup')).is_file() and (p / (p.name + '.rsc')).is_file()),
                     reverse=True)
    for old in backups[2:]:
        shutil.rmtree(old)
        log(f'  pruned old server backup {old.name}')
    return complete


def backup_files(dev_id, name, root=None):
    """Resolve only complete, non-symlink archive pairs for this router."""
    import re
    if not re.fullmatch(r'patchpilot-\d{8}-\d{6}-\d{6}-[0-9a-f]{8}', name):
        return None
    root = Path(root) if root is not None else DATA_DIR / 'router-backups'
    folder = root / str(int(dev_id))
    pair = folder / name
    if any(p.is_symlink() for p in (root, folder, pair)) or not pair.is_dir():
        return None
    files = {ext: pair / f'{name}.{ext}' for ext in ('backup', 'rsc')}
    try:
        if all(not p.is_symlink() and p.is_file() and p.stat().st_size > 0 for p in files.values()):
            return files
    except FileNotFoundError:
        pass
    return None


def list_backups(dev_id, root=None):
    root = Path(root) if root is not None else DATA_DIR / 'router-backups'
    folder = root / str(int(dev_id))
    if root.is_symlink() or folder.is_symlink() or not folder.is_dir():
        return []
    result = []
    for pair in sorted(folder.iterdir(), reverse=True):
        files = backup_files(dev_id, pair.name, root)
        if files:
            try:
                sizes = {ext: p.stat().st_size for ext, p in files.items()}
            except FileNotFoundError:
                continue
            try:
                date = datetime.strptime(pair.name.split('-', 1)[1].rsplit('-', 1)[0], '%Y%m%d-%H%M%S-%f')
            except ValueError:
                continue
            result.append(dict(name=pair.name, date=date.strftime('%Y-%m-%d %H:%M:%S UTC'), sizes=sizes))
    return result
