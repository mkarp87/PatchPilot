#!/usr/bin/env bash
# Update an existing PatchPilot installation. Run as root.
set -Eeuo pipefail
umask 077
APP=/opt/patchpilot
KEEP=2
ZIP=${1:-}
if [[ $# != 1 || ! -f "$ZIP" ]]; then
  echo "Usage: $0 /tmp/patchpilot-release.zip" >&2; exit 2
fi
[[ $EUID == 0 ]] || { echo 'Run as root.' >&2; exit 2; }
ZIP=$(realpath "$ZIP")
for cmd in docker python3 tar flock; do command -v "$cmd" >/dev/null || { echo "Missing: $cmd"; exit 2; }; done
exec 9>/run/lock/patchpilot-update.lock
flock -n 9 || { echo 'Another update is running.'; exit 1; }
cd "$APP"
[[ -f docker-compose.yml && -f data/patchpilot.db ]] || { echo 'Expected existing installation and database not found.';
 exit 1; }
docker compose config --quiet
# Confirm the database is actually the standard bind-mounted persistent database.
docker compose config --format json | python3 -c 'import json,sys,os; s=json.load(sys.stdin)["services"]["patchpilot"]; 
assert any(v.get("type")=="bind" and os.path.realpath(v.get("source",""))=="/opt/patchpilot/data" and v.get("target")=="
/data" for v in s.get("volumes",[])), "Nonstandard data mount; update manually"'
WORK=$(mktemp -d /tmp/patchpilot-update.XXXXXX)
BACKUP=/opt/patchpilot-preupdate-$(date +%Y%m%d-%H%M%S-%N).tar.gz
STOPPED=0
SUCCESS=0
finish() {
  local rc=$?
  rm -rf -- "$WORK"
  if (( rc != 0 && STOPPED == 1 && SUCCESS == 0 )); then
    echo "Update failed. No Docker cleanup was performed." >&2
    if [[ -f $BACKUP ]]; then echo "Rollback archive: $BACKUP" >&2; else echo "No complete rollback archive was created;
 source installation was not changed." >&2; fi
    echo 'Do not restore over a running application. See rollback instructions.' >&2
  fi
}
trap finish EXIT
# Validate archive paths and extract only release source files, never data or Compose settings.
python3 - "$ZIP" "$WORK" <<'PY'
import sys, zipfile, pathlib, stat, shutil
src, dst = sys.argv[1:]
allowed = {'app','tools','tests','Dockerfile','requirements.txt','README.md','.dockerignore','update.sh'}
with zipfile.ZipFile(src) as z:
    for m in z.infolist():
        p = pathlib.PurePosixPath(m.filename)
        if p.is_absolute() or '..' in p.parts or '\\' in m.filename or stat.S_ISLNK(m.external_attr >> 16):
            raise SystemExit('Unsafe archive member: '+m.filename)
        if len(p.parts)<2 or p.parts[0]!='patchpilot' or p.parts[1] not in allowed: continue
        target=pathlib.Path(dst).joinpath(*p.parts)
        if m.is_dir(): target.mkdir(parents=True,exist_ok=True)
        else:
            target.parent.mkdir(parents=True,exist_ok=True)
            with z.open(m) as a, target.open('wb') as b: shutil.copyfileobj(a,b)
root=pathlib.Path(dst)/'patchpilot'
for f in ('app/main.py','Dockerfile','requirements.txt'):
    if not (root/f).is_file(): raise SystemExit('Missing release file: '+f)
PY
# Fail conservatively when less than 2 GiB plus the current installation size is free.
python3 - "$APP" <<'PY'
import shutil, subprocess, sys
p=sys.argv[1]; size=int(subprocess.check_output(['du','-sb',p]).split()[0]); free=shutil.disk_usage(p).free
if free < size+2*1024**3: raise SystemExit('Insufficient conservative disk headroom; free space or expand disk first.')
PY
python3 - <<'PY'
import sqlite3
with sqlite3.connect('file:data/patchpilot.db?mode=ro',uri=True) as db:
    rows=db.execute("SELECT id,title,status FROM jobs WHERE status IN ('running','queued','waiting')").fetchall()
    if rows: raise SystemExit('Active jobs; update refused: '+str(rows))
PY
echo 'Ensure no scheduled jobs are about to start. Stop using the UI and Telegram during the update.'
read -r -p 'Proceed with update and cleanup? [y/N] ' answer
[[ $answer == y || $answer == Y ]] || exit 0
# Check again immediately before stop.
python3 - <<'PY'
import sqlite3
with sqlite3.connect('file:data/patchpilot.db?mode=ro',uri=True) as db:
    if db.execute("SELECT 1 FROM jobs WHERE status IN ('running','queued','waiting') LIMIT 1").fetchone(): raise SystemE
xit('Active jobs; update refused.')
PY
STOPPED=1
docker compose stop patchpilot
tar -czf "$BACKUP.partial" -C /opt patchpilot
tar -tzf "$BACKUP.partial" >/dev/null
mv -- "$BACKUP.partial" "$BACKUP"
for item in app tools tests Dockerfile requirements.txt README.md .dockerignore; do
  if [[ -e "$WORK/patchpilot/$item" ]]; then cp -a -- "$WORK/patchpilot/$item" "$APP/"; fi
done
docker compose up -d --build patchpilot
for ((i=0;i<60;i++)); do
  CID=$(docker compose ps -q patchpilot)
  if [[ -n $CID ]] && [[ $(docker inspect -f '{{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}}' "$CID") =
= healthy ]]; then SUCCESS=1; break; fi
  sleep 3
done
(( SUCCESS == 1 )) || { docker compose logs --tail=50 patchpilot; exit 1; }
echo 'PatchPilot health check passed. Cleaning unused build cache and dangling images.'
# Global Docker cache cleanup; no stopped-container, volume or network removal.
docker builder prune -a -f || echo 'Build cache cleanup failed; inspect manually.'
docker image prune -f || echo 'Dangling image cleanup failed; inspect manually.'
# Keep two newest complete installation archives. Never touch router or recovery backups.
python3 - "$KEEP" <<'PY'
from pathlib import Path
import sys
files=sorted((p for p in Path('/opt').glob('patchpilot-preupdate-*.tar.gz') if p.is_file() and not p.is_symlink()),key=l
ambda p:p.stat().st_mtime_ns,reverse=True)
for p in files[int(sys.argv[1]):]: p.unlink()
PY
apt-get clean || true
journalctl --vacuum-size=50M || true
# Remove only the supplied release from /tmp, after success.
if [[ $ZIP == /tmp/patchpilot-*.zip ]]; then rm -f -- "$ZIP"; fi
docker compose ps
docker system df
df -h /
echo "Update complete. Rollback archive: $BACKUP"