#!/usr/bin/env bash
# Explicit first migration; subsequent runs preserve active host mode.
set -Eeuo pipefail
umask 077
UPDATER_VERSION=2.0.2
if [[ ${1:-} == --version ]]; then echo "$UPDATER_VERSION"; exit 0; fi
APP=/opt/patchpilot
[[ $EUID == 0 && $# -ge 1 && $# -le 2 ]] || { echo 'Usage: update.sh /tmp/patchpilot.zip [--host] (root)'; exit 2; }
ZIP=$(realpath "$1"); FLAG=${2:-}; [[ -f $ZIP && ( -z $FLAG || $FLAG == --host ) ]]
for c in docker python3 tar flock ip systemctl; do command -v "$c" >/dev/null; done
exec 9>/run/lock/patchpilot-update.lock; flock -n 9
cd "$APP"; [[ -f data/patchpilot.db && -f docker-compose.yml ]]
# Persist the deployment choice independently of container lifetime. A migrated
# installation must not silently revert to bridge after docker compose down.
MODE=$(docker inspect --type container patchpilot --format '{{.HostConfig.NetworkMode}}' 2>/dev/null || true)
DEFAULT_MODE=$(docker compose -f docker-compose.yml config --format json | python3 -c 'import json,sys; print(json.load(sys.stdin)["services"]["patchpilot"].get("network_mode","bridge"))')
OLD=docker-compose.yml
if [[ $MODE == host && $DEFAULT_MODE != host && -f docker-compose.host.yml ]]; then OLD=docker-compose.host.yml; fi
NEW=docker-compose.yml
if [[ $FLAG == --host || $MODE == host || $DEFAULT_MODE == host || -f /etc/patchpilot/host-network.json ]]; then NEW=docker-compose.host.yml; fi
if [[ -z $MODE ]]; then MODE=$DEFAULT_MODE; fi
WORK=$(mktemp -d); BACKUP=/opt/patchpilot-preupdate-$(date +%Y%m%d-%H%M%S-%N).tar.gz
trap 'rc=$?; rm -rf "$WORK"; if ((rc)); then echo "Update failed. If created, backup: $BACKUP. Inspect logs before restoring." >&2; fi' EXIT
python3 - "$ZIP" "$WORK" <<'PY'
import pathlib,stat,sys,zipfile,shutil
with zipfile.ZipFile(sys.argv[1]) as z:
    allowed={'app','tools','tests','Dockerfile','requirements.txt','README.md','.dockerignore','update.sh','docker-compose.host.yml','docker-compose.yml','docker-compose.bridge.yml'}
    for m in z.infolist():
        p=pathlib.PurePosixPath(m.filename)
        if p.is_absolute() or '..' in p.parts or '\\' in m.filename or stat.S_ISLNK(m.external_attr>>16): raise SystemExit('Unsafe ZIP member')
        if len(p.parts)<2 or p.parts[0]!='patchpilot' or p.parts[1] not in allowed: continue
        t=pathlib.Path(sys.argv[2]).joinpath(*p.parts[1:])
        if m.is_dir(): t.mkdir(parents=True,exist_ok=True)
        else:
            t.parent.mkdir(parents=True,exist_ok=True)
            with z.open(m) as a,t.open('wb') as b: shutil.copyfileobj(a,b)
for f in ('app/main.py','Dockerfile','requirements.txt','docker-compose.host.yml','docker-compose.yml','docker-compose.bridge.yml','update.sh','tools/host_network_agent.py','tools/patchpilot-network.service','app/version.py'):
    if not (pathlib.Path(sys.argv[2])/f).is_file(): raise SystemExit('Missing '+f)
PY
docker compose -f "$OLD" config --format json | python3 -c 'import json,sys,os; s=json.load(sys.stdin)["services"]["patchpilot"]; assert any(v.get("type")=="bind" and os.path.realpath(v.get("source",""))=="/opt/patchpilot/data" and v.get("target")=="/data" for v in s.get("volumes",[])), "Nonstandard data mount"'
python3 - <<'PY'
import shutil,subprocess,sqlite3
if shutil.disk_usage('.').free < int(subprocess.check_output(['du','-sb','.']).split()[0])+2*1024**3: raise SystemExit('Insufficient disk headroom')
with sqlite3.connect('file:data/patchpilot.db?mode=ro',uri=True) as db:
    rows=db.execute("SELECT id,title,status FROM jobs WHERE status IN ('running','queued','waiting')").fetchall()
    if rows: raise SystemExit('Active jobs; update refused: '+repr(rows))
PY
if [[ $NEW == docker-compose.host.yml ]]; then
  # Read existing Compose settings even when the container is removed. Prefer
  # its live effective settings when it exists; never silently pick a wildcard.
  BIND=${PATCHPILOT_WEB_BIND:-}
  WEB_PORT=${PATCHPILOT_WEB_PORT:-}
  EXISTING_ENV=$(docker inspect --type container patchpilot --format '{{range .Config.Env}}{{println .}}{{end}}' 2>/dev/null || true)
  if [[ $MODE == host ]]; then
    [[ -n $BIND ]] || BIND=$(printf '%s\n' "$EXISTING_ENV" | sed -n 's/^PATCHPILOT_WEB_BIND=//p')
    [[ -n $WEB_PORT ]] || WEB_PORT=$(printf '%s\n' "$EXISTING_ENV" | sed -n 's/^PATCHPILOT_WEB_PORT=//p')
  fi
  if [[ -f .env ]]; then
    [[ -n $BIND ]] || BIND=$(sed -n 's/^PATCHPILOT_WEB_BIND=//p' .env | tail -1)
    [[ -n $WEB_PORT ]] || WEB_PORT=$(sed -n 's/^PATCHPILOT_WEB_PORT=//p' .env | tail -1)
  fi
  if [[ -z $BIND || $BIND == 0.0.0.0 ]]; then read -r -p 'LAN IPv4 address for web listener: ' BIND; fi
  WEB_PORT=${WEB_PORT:-8080}
  export PATCHPILOT_WEB_PORT="$WEB_PORT"
  python3 -c 'import sys; assert 1 <= int(sys.argv[1]) <= 65535, "Invalid web port"' "$WEB_PORT"
  python3 - "$BIND" <<'BINDPY'
import ipaddress, json, subprocess, sys
addr=ipaddress.IPv4Address(sys.argv[1])
links=json.loads(subprocess.check_output(['ip','-j','-4','address','show','dev','eth0']))
if addr.is_unspecified or not any(x.get('local')==str(addr) for l in links for x in l.get('addr_info',[])):
    raise SystemExit('Web bind must be an existing eth0 IPv4 address')
BINDPY
  export PATCHPILOT_WEB_BIND="$BIND"
  if [[ $MODE != host && ! -f /etc/patchpilot/host-network.json ]]; then
    python3 - <<'PY'
import sqlite3
with sqlite3.connect('file:data/patchpilot.db?mode=ro',uri=True) as db:
    if db.execute('SELECT 1 FROM vpn_tunnels LIMIT 1').fetchone(): raise SystemExit('VPN configuration exists; migrate/review VPNs manually before host mode')
PY
  fi
fi
echo "Current mode: $MODE; deployment: $NEW. Use console access. No default routes or IP addresses will be changed by migration."
read -r -p 'Proceed after stopping UI and scheduled work? [y/N] ' ans; [[ $ans == y || $ans == Y ]] || exit 0
python3 - <<'PY'
import sqlite3
with sqlite3.connect('file:data/patchpilot.db?mode=ro',uri=True) as db:
    rows=db.execute("SELECT id,title,status FROM jobs WHERE status IN ('running','queued','waiting')").fetchall()
    if rows: raise SystemExit('Active jobs; update refused: '+repr(rows))
PY
docker compose -f "$OLD" stop patchpilot
tar -czf "$BACKUP.partial" -C /opt patchpilot; tar -tzf "$BACKUP.partial" >/dev/null; mv "$BACKUP.partial" "$BACKUP"
for item in app tools tests Dockerfile requirements.txt README.md .dockerignore docker-compose.host.yml docker-compose.bridge.yml; do [[ ! -e $WORK/$item ]] || cp -a "$WORK/$item" "$APP/"; done
if [[ $NEW == docker-compose.host.yml ]]; then
  install -d -m 0700 /etc/patchpilot /usr/local/lib/patchpilot
  # Save previous external controller configuration before updating it.
  for file in /etc/patchpilot/host-network.json /usr/local/lib/patchpilot/host_network_agent.py /etc/systemd/system/patchpilot-network.service /var/lib/patchpilot-network/state.json; do
    if [[ -f $file ]]; then install -D -m 0600 "$file" "${BACKUP}.host${file}"; fi
  done
  if [[ ! -e /etc/patchpilot/host-network.json ]]; then
    printf '%s\n' '{"lan_interface":"eth0","management_interfaces":["eth1","eth2"]}' > /etc/patchpilot/host-network.json
  fi
  python3 - <<'PY'
from pathlib import Path
import os
p=Path('.env'); lines=p.read_text().splitlines() if p.exists() else []
lines=[x for x in lines if not x.strip().startswith(('PATCHPILOT_WEB_BIND=','PATCHPILOT_WEB_PORT='))]
p.write_text('\n'.join(lines+['PATCHPILOT_WEB_BIND='+os.environ['PATCHPILOT_WEB_BIND'],'PATCHPILOT_WEB_PORT='+os.environ['PATCHPILOT_WEB_PORT']])+'\n'); p.chmod(0o600)
PY
  install -m 0644 tools/host_network_agent.py /usr/local/lib/patchpilot/host_network_agent.py
  install -m 0644 tools/patchpilot-network.service /etc/systemd/system/patchpilot-network.service
  systemctl daemon-reload; systemctl enable patchpilot-network; systemctl restart patchpilot-network
  for i in {1..20}; do [[ ! -S /run/patchpilot-network/control.sock ]] || break; sleep 1; done
  [[ -S /run/patchpilot-network/control.sock ]]; systemctl is-active --quiet patchpilot-network
  # Standard docker compose commands now use host networking, too.
  if [[ $DEFAULT_MODE != host ]]; then cp -a docker-compose.yml docker-compose.bridge.yml.bak; fi
  install -m 0600 "$WORK/docker-compose.host.yml" docker-compose.yml
  NEW=docker-compose.yml
fi
docker compose -f "$NEW" config --quiet
docker compose -f "$NEW" up -d --build --force-recreate patchpilot
ok=0
for i in {1..60}; do
  if [[ $(docker inspect --type container -f '{{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}}' patchpilot) == healthy ]]; then ok=1; break; fi
  sleep 3
done
[[ $ok == 1 ]] || { docker compose -f "$NEW" logs --tail=50 patchpilot; exit 1; }
if [[ $(docker compose -f "$NEW" config --format json | python3 -c 'import json,sys; print(json.load(sys.stdin)["services"]["patchpilot"].get("network_mode","bridge"))') == host ]]; then
  [[ $(docker inspect --type container -f '{{.HostConfig.NetworkMode}}' patchpilot) == host ]]
  docker exec patchpilot python -c 'from app.host_network import call; from app.version import VERSION; s=call("status"); assert s.get("version")==VERSION, "Controller version mismatch"; print("Host controller",s["version"])' 
fi
EXPECTED=$(python3 -c 'from app.version import VERSION; print(VERSION)')
[[ $(docker exec patchpilot python -c 'from app.version import VERSION; print(VERSION)') == "$EXPECTED" ]] || { echo 'Running application version mismatch' >&2; exit 1; }
echo "Running release: $EXPECTED"
if [[ $(docker inspect --type container -f '{{.HostConfig.NetworkMode}}' patchpilot) == host ]]; then
  cmp -s tools/host_network_agent.py /usr/local/lib/patchpilot/host_network_agent.py || { echo 'Installed controller source mismatch' >&2; exit 1; }
fi
for f in app/main.py app/version.py app/templates/routing.html app/templates/settings.html app/templates/_router_settings.html app/templates/routers.html app/templates/dashboard.html app/rest_provision.py app/rest_certificates.py app/mikrotik.py app/scheduler.py app/host_network.py app/host_entrypoint.py app/listener_settings.py app/bulk_router_settings.py app/static/app.js app/static/app.css; do
  [[ $(sha256sum "$APP/$f" | cut -d' ' -f1) == $(docker exec patchpilot sha256sum "/opt/patchpilot/$f" | cut -d' ' -f1) ]] || { echo "Running source mismatch: $f" >&2; exit 1; }
done
install -m 0700 "$WORK/update.sh" "$APP/update.sh"
[[ $(bash "$APP/update.sh" --version) == "$EXPECTED" ]] || { echo "Installed updater version mismatch" >&2; exit 1; }
echo "Installed updater: $(bash "$APP/update.sh" --version)"
python3 - <<'PY'
from pathlib import Path
files=sorted(Path('/opt').glob('patchpilot-preupdate-*.tar.gz'),key=lambda p:p.stat().st_mtime_ns,reverse=True)
for p in files[2:]:
    if p.is_file() and not p.is_symlink(): p.unlink()
PY
echo "Update complete. Rollback archive: $BACKUP. Release ZIP retained."
