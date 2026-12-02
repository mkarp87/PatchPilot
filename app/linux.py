"""Linux (Debian/Ubuntu) servers: enrollment, status checks, one-at-a-time update batches."""
import base64
import io
import json
import os
import re
import shutil
from concurrent.futures import ThreadPoolExecutor

import ansible_runner
import paramiko

from . import approvals, db, registry, security, telegram
from .config import ANSIBLE_DIR, KNOWN_HOSTS, RUNNER_DIR, SERVICE_USER, SSH_KEY

ANSI = re.compile(r"\x1b\[[0-9;]*m")
DEFAULT_PATHS = {"apt-get": "/usr/bin/apt-get", "dpkg": "/usr/bin/dpkg",
                 "systemctl": "/usr/bin/systemctl", "docker": "/usr/bin/docker"}
LOCK = "-o DPkg::Lock::Timeout=600"
CONF = "-o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold"


# ------------------------------------------------------------------ the exact commands we run
def host_commands(paths: dict) -> dict:
    """Single source of truth: these strings are both whitelisted in sudoers and run by the playbooks."""
    p = {**DEFAULT_PATHS, **(paths or {})}
    apt = p["apt-get"]
    return {
        "update": f"{apt} -q {LOCK} update",
        "upgrade": f"{apt} -q -y {LOCK} {CONF} upgrade",
        "dist-upgrade": f"{apt} -q -y {LOCK} {CONF} dist-upgrade",
        "autoremove": f"{apt} -q -y {LOCK} autoremove",
        "dpkg_configure": f"{p['dpkg']} --configure -a",
        "reboot": f"{p['systemctl']} reboot",
        "docker": p["docker"],
    }


def _sudoers_escape(cmd: str) -> str:
    return re.sub(r"([\\,:=])", r"\\\1", cmd)


def build_sudoers(paths: dict, docker: bool) -> str:
    c = host_commands(paths)
    cmds = [c["update"], c["upgrade"], c["dist-upgrade"], c["autoremove"], c["dpkg_configure"], c["reboot"]]
    if docker:
        cmds.append(c["docker"])  # any docker args: docker access is root-equivalent by nature
    allowed = ", \\\n    ".join(_sudoers_escape(x) for x in cmds)
    u = SERVICE_USER
    return (
        "# Managed by PatchPilot - only the exact commands PatchPilot runs are allowed.\n"
        f'Defaults:{u} env_keep += "DEBIAN_FRONTEND NEEDRESTART_MODE APT_LISTCHANGES_FRONTEND LC_ALL"\n'
        f"{u} ALL=(root) NOPASSWD: \\\n    {allowed}\n"
    )


# ------------------------------------------------------------------ SSH helpers (enrollment only)
class _TrustOnFirstUse(paramiko.MissingHostKeyPolicy):
    def missing_host_key(self, client, hostname, key):
        client.get_host_keys().add(hostname, key.get_name(), key)
        client.save_host_keys(str(KNOWN_HOSTS))


def _ssh(address, port, username, password=None, private_key=None, use_app_key=False):
    client = paramiko.SSHClient()
    client.load_host_keys(str(KNOWN_HOSTS))
    client.set_missing_host_key_policy(_TrustOnFirstUse())
    pkey = None
    if use_app_key:
        pkey = paramiko.Ed25519Key.from_private_key_file(str(SSH_KEY))
    elif private_key:
        for cls in (paramiko.Ed25519Key, paramiko.ECDSAKey, paramiko.RSAKey):
            try:
                pkey = cls.from_private_key(io.StringIO(private_key), password=password or None)
                break
            except Exception:  # noqa: BLE001
                continue
        if pkey is None:
            raise RuntimeError("Could not parse the private key (ed25519 / ecdsa / rsa supported)")
    try:
        client.connect(address, port=port, username=username, password=None if pkey else password, pkey=pkey,
                       timeout=15, auth_timeout=20, banner_timeout=20, look_for_keys=False, allow_agent=False)
    except paramiko.BadHostKeyException as e:
        raise RuntimeError(f"HOST KEY MISMATCH for {address}. If the server was rebuilt, use "
                           f"'Forget host key' on the Settings page and try again. ({e})") from None
    return client


def _exec(client, cmd, stdin_data=None, timeout=600):
    stdin, stdout, stderr = client.exec_command(cmd, timeout=timeout)
    if stdin_data is not None:
        stdin.write(stdin_data)
        stdin.channel.shutdown_write()
    out = stdout.read().decode(errors="replace")
    err = stderr.read().decode(errors="replace")
    return stdout.channel.recv_exit_status(), out, err


def _run_as_root(client, username, sudo_password, script):
    """Run a bash script as root via the admin login, using sudo -S if needed."""
    if username == "root":
        return _exec(client, "bash -s", script)
    rc, _, _ = _exec(client, "sudo -n true")
    if rc == 0:
        return _exec(client, "sudo -n bash -s", script)
    if not sudo_password:
        raise RuntimeError("sudo requires a password but none was given")
    rc, out, err = _exec(client, "sudo -S -p '' bash -s", sudo_password + "\n" + script)
    if "incorrect password" in err.lower() or "sorry, try again" in err.lower():
        raise RuntimeError("sudo password was rejected")
    return rc, out, err


PROBE = r"""
. /etc/os-release 2>/dev/null; echo "OS=$ID|$ID_LIKE|$PRETTY_NAME"
for c in apt-get dpkg systemctl docker; do echo "PATH_$c=$(command -v $c || PATH=$PATH:/usr/sbin:/sbin command -v $c)"; done
"""


def enroll(job, params: dict):
    """params: name, address, port, username, password, sudo_password, private_key, group_id, docker_enabled"""
    security.ensure_ssh_key()
    addr, port, user = params["address"].strip(), int(params.get("port") or 22), params["username"].strip()
    job.log(f"Connecting to {user}@{addr}:{port} ...")
    client = _ssh(addr, port, user, params.get("password"), params.get("private_key"))
    try:
        rc, out, err = _exec(client, "sh -s", PROBE)
        info = dict(line.split("=", 1) for line in out.splitlines() if "=" in line)
        os_id, id_like, pretty = (info.get("OS", "").split("|") + ["", "", ""])[:3]
        job.log(f"Detected: {pretty or 'unknown OS'}")
        if not re.search(r"\b(debian|ubuntu)\b", f"{os_id} {id_like}"):
            raise RuntimeError("Only Debian/Ubuntu (apt) hosts are supported")
        paths = {k: info.get(f"PATH_{k}") or v for k, v in DEFAULT_PATHS.items()}
        docker = bool(params.get("docker_enabled"))
        sudoers = build_sudoers(paths, docker)
        pub = security.public_key()
        u = SERVICE_USER
        script = f"""set -eu
export DEBIAN_FRONTEND=noninteractive
need_update=1
for pkg in python3 sudo; do
  if ! command -v $pkg >/dev/null 2>&1; then
    [ $need_update = 1 ] && apt-get -q update >/dev/null && need_update=0
    apt-get -q -y install $pkg >/dev/null && echo "installed $pkg"
  fi
done
if ! id -u {u} >/dev/null 2>&1; then
  useradd -m -s /bin/bash -c "PatchPilot service account" {u} && echo "created user {u}"
fi
usermod -p '*' {u}            # no password login at all, key only
H=$(getent passwd {u} | cut -d: -f6)
install -d -m 700 -o {u} -g $(id -gn {u}) "$H/.ssh"
echo {base64.b64encode(pub.encode()).decode()} | base64 -d > "$H/.ssh/authorized_keys"
chown {u}:$(id -gn {u}) "$H/.ssh/authorized_keys"; chmod 600 "$H/.ssh/authorized_keys"
echo {base64.b64encode(sudoers.encode()).decode()} | base64 -d > /etc/sudoers.d/.patchpilot.tmp
chmod 440 /etc/sudoers.d/.patchpilot.tmp
visudo -cf /etc/sudoers.d/.patchpilot.tmp >/dev/null
mv /etc/sudoers.d/.patchpilot.tmp /etc/sudoers.d/{u}
echo PP_BOOTSTRAP_OK
"""
        job.log(f"Creating service account '{u}', installing SSH key and restricted sudoers ...")
        rc, out, err = _run_as_root(client, user, params.get("sudo_password"), script)
        for line in out.splitlines():
            if line and line != "PP_BOOTSTRAP_OK":
                job.log("  " + line)
        if rc != 0 or "PP_BOOTSTRAP_OK" not in out:
            raise RuntimeError(f"Bootstrap failed (rc={rc}): {err.strip()[-800:]}")
    finally:
        client.close()

    job.log(f"Verifying key login as '{SERVICE_USER}' ...")
    c2 = _ssh(addr, port, SERVICE_USER, use_app_key=True)
    try:
        rc, out, err = _exec(c2, "sudo -n -l")
        if rc != 0:
            raise RuntimeError(f"sudo check failed: {err.strip()}")
    finally:
        c2.close()
    job.log("Key login + sudo rules OK. Credentials you entered have been discarded.")

    existing = db.one("SELECT id FROM linux_hosts WHERE address=? AND port=?", (addr, port))
    fields = dict(name=params["name"].strip() or addr, group_id=params.get("group_id") or None,
                  docker_enabled=int(docker), paths_json=json.dumps(paths), enrolled_at=db.now(),
                  status="new", error=None)
    if existing:
        host_id = existing["id"]
        db.update("linux_hosts", host_id, **fields)
    else:
        host_id = db.ex("INSERT INTO linux_hosts(name, address, port) VALUES (?,?,?)", (fields["name"], addr, port))
        db.update("linux_hosts", host_id, **fields)
    job.log("Running first status check ...")
    return check_host(job, host_id)


def unenroll_cleanup(job, host_id, username, password, sudo_password, private_key=None):
    h = db.one("SELECT * FROM linux_hosts WHERE id=?", (host_id,))
    client = _ssh(h["address"], h["port"], username, password, private_key)
    try:
        u = SERVICE_USER
        script = f"set -e\nrm -f /etc/sudoers.d/{u}\npkill -u {u} || true\nsleep 1\nuserdel -r {u} 2>/dev/null || true\necho PP_OK\n"
        rc, out, err = _run_as_root(client, username, sudo_password, script)
        if "PP_OK" not in out:
            raise RuntimeError(err.strip())
    finally:
        client.close()
    job.log(f"Removed '{SERVICE_USER}' account and sudoers file from {h['name']}")
    db.ex("DELETE FROM linux_hosts WHERE id=?", (host_id,))
    return True


# ------------------------------------------------------------------ Ansible runs
def _run_playbook(job, host, playbook, extravars):
    pdir = RUNNER_DIR / f"job{job.id}-h{host['id']}-{playbook.split('.')[0]}"
    shutil.rmtree(pdir, ignore_errors=True)
    pdir.mkdir(parents=True)
    os.symlink(ANSIBLE_DIR, pdir / "project")
    alias = f"{re.sub(r'[^A-Za-z0-9_.-]', '_', host['name'])}"
    inventory = {"all": {"hosts": {alias: {
        "ansible_host": host["address"], "ansible_port": host["port"], "ansible_user": SERVICE_USER,
        "ansible_ssh_private_key_file": str(SSH_KEY), "ansible_python_interpreter": "auto_silent"}}}}
    envvars = {
        "ANSIBLE_HOST_KEY_CHECKING": "True",
        "ANSIBLE_SSH_ARGS": f"-o UserKnownHostsFile={KNOWN_HOSTS} -o StrictHostKeyChecking=yes "
                            "-o ControlMaster=auto -o ControlPersist=60s -o ServerAliveInterval=15",
        "ANSIBLE_SSH_CONTROL_PATH_DIR": "/tmp/pp-cp",
        "ANSIBLE_PIPELINING": "True",
        "ANSIBLE_NOCOLOR": "1",
        "ANSIBLE_RETRY_FILES_ENABLED": "False",
        "ANSIBLE_TIMEOUT": "20",
    }
    results = {}

    def on_event(ev):
        out = ev.get("stdout")
        if out:
            out = ANSI.sub("", out).strip("\n")
            if out.strip():
                job.log(out)
        if ev.get("event") in ("runner_on_ok", "runner_on_failed", "runner_on_unreachable"):
            d = ev.get("event_data", {})
            results[d.get("task")] = (ev["event"], d.get("res", {}))
        return True

    r = ansible_runner.run(private_data_dir=str(pdir), playbook=playbook, inventory=inventory,
                           extravars=extravars, envvars=envvars, event_handler=on_event,
                           cancel_callback=lambda: job.cancelled, quiet=True)
    unreachable = any(ev == "runner_on_unreachable" for ev, _ in results.values())
    shutil.rmtree(pdir, ignore_errors=True)
    return r.rc, unreachable, results


def _cmd_vars(host, group):
    c = host_commands(json.loads(host.get("paths_json") or "{}"))
    mode = (group or {}).get("upgrade_mode") or "upgrade"
    s = lambda x: f"sudo -n {x}"  # noqa: E731
    return {
        "pp_upgrade_mode": mode,
        "pp_cmd_update": s(c["update"]),
        "pp_cmd_upgrade": s(c[mode]),
        "pp_cmd_autoremove": s(c["autoremove"]),
        "pp_cmd_dpkg_configure": s(c["dpkg_configure"]),
        "pp_cmd_reboot": f"/usr/bin/sudo -n {c['reboot']}",
    }


def _host_and_group(host_id):
    h = db.one("SELECT * FROM linux_hosts WHERE id=?", (host_id,))
    g = db.one("SELECT * FROM groups WHERE id=?", (h["group_id"],)) if h and h["group_id"] else None
    return h, g


def check_host(job, host_id):
    h, g = _host_and_group(host_id)
    if not h:
        job.log(f"host {host_id} not found")
        return False
    job.log(f"=== Checking {h['name']} ({h['address']}) ===")
    rc, unreachable, results = _run_playbook(job, h, "check.yml", {**_cmd_vars(h, g), "pp_docker": bool(h["docker_enabled"])})
    ev, res = results.get("Collect status", (None, {}))
    if unreachable or ev != "runner_on_ok":
        msg = "unreachable" if unreachable else "check failed"
        detail = next((r.get("msg") or r.get("stderr") for e, r in results.values() if e != "runner_on_ok"), "")
        db.update("linux_hosts", host_id, status="unreachable" if unreachable else "error",
                  error=f"{msg}: {str(detail)[:500]}", last_check=db.now())
        return False
    data = json.loads(res["stdout"])
    pending = data["pending"]
    sec = sum(1 for p in pending if p["security"])
    db.update("linux_hosts", host_id, os=data["os"], kernel=data["kernel"], uptime_s=data["uptime_s"],
              pending_count=len(pending), security_count=sec,
              pending_json=json.dumps({"packages": pending, "kept_back": data["kept_back"],
                                       "reboot_pkgs": data["reboot_pkgs"]}),
              reboot_required=int(data["reboot_required"]), docker_present=int(data["docker_present"]),
              status="pending" if pending else "ok", error=data.get("docker_error") or data.get("apt_error") or None,
              last_check=db.now())
    job.log(f"{h['name']}: {len(pending)} pending ({sec} security), reboot required: {data['reboot_required']}")
    if h["docker_enabled"]:
        _sync_containers(job, host_id, data["containers"])
    return True


def _sync_containers(job, host_id, containers):
    seen = set()

    def status_for(c):
        if c["swarm"]:
            return c, ("swarm", None)
        return c, registry.image_status(c["image"], c["repo_digests"])

    with ThreadPoolExecutor(max_workers=6) as pool:
        checked = list(pool.map(status_for, containers))
    for c, (st, rd) in checked:
        seen.add(c["name"])
        db.ex("""INSERT INTO containers(host_id,name,container_id,image,image_id,state,compose_project,compose_service,
                   compose_workdir,compose_files,local_digests,remote_digest,update_status,last_seen)
                 VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                 ON CONFLICT(host_id,name) DO UPDATE SET container_id=excluded.container_id, image=excluded.image,
                   image_id=excluded.image_id, state=excluded.state, compose_project=excluded.compose_project,
                   compose_service=excluded.compose_service, compose_workdir=excluded.compose_workdir,
                   compose_files=excluded.compose_files, local_digests=excluded.local_digests,
                   remote_digest=excluded.remote_digest, update_status=excluded.update_status,
                   last_seen=excluded.last_seen""",
              (host_id, c["name"], c["id"], c["image"], c["image_id"], c["state"], c["compose_project"],
               c["compose_service"], c["compose_workdir"], c["compose_files"], json.dumps(c["repo_digests"]),
               rd, st, db.now()))
    for row in db.q("SELECT id, name FROM containers WHERE host_id=?", (host_id,)):
        if row["name"] not in seen:
            db.ex("DELETE FROM containers WHERE id=?", (row["id"],))
    outdated = sum(1 for _, (st, _) in checked if st == "outdated")
    job.log(f"Containers: {len(containers)} found, {outdated} with newer images available")


def update_host(job, host_id, reboot_mode=None, autoremove=True):
    """reboot_mode: None = group policy, else 'always' | 'required' | 'never'."""
    h, g = _host_and_group(host_id)
    g = g or {}
    reboot_mode = reboot_mode or g.get("reboot_mode", "always")
    if not check_host(job, host_id):
        job.log("Pre-upgrade status check failed; upgrade skipped")
        return False
    db.update("linux_hosts", host_id, status="updating", error=None)
    targets = []
    if g.get("update_containers", 1) and h["docker_enabled"]:
        for c in db.q("SELECT * FROM containers WHERE host_id=? AND update_enabled=1 AND update_status != 'swarm'", (host_id,)):
            if "patchpilot" in (c["image"] or "").lower():
                job.log(f"Skipping {c['name']}: PatchPilot will not update itself mid-run")
                continue
            targets.append({k: c[k] for k in ("name", "compose_project", "compose_service", "compose_workdir", "compose_files")})
    job.log(f"=== Updating {h['name']} ({h['address']}) - reboot: {REBOOT_LABEL[reboot_mode]}, "
            f"{len(targets)} container(s) selected ===")
    extra = {**_cmd_vars(h, g),
             "pp_reboot_mode": reboot_mode,
             "pp_autoremove": autoremove,
             "pp_reboot_timeout": int(db.get_setting("reboot_timeout", 900)),
             "pp_containers_b64": base64.b64encode(json.dumps(targets).encode()).decode() if targets else ""}
    rc, unreachable, results = _run_playbook(job, h, "update.yml", extra)
    ok = rc == 0 and not unreachable
    if ok:
        db.update("linux_hosts", host_id, last_update=db.now())
    # Always re-check so the dashboard reflects reality, then mark failures.
    post_ok = check_host(job, host_id)
    if ok and not post_ok:
        job.log("Post-upgrade status check failed")
        telegram.notify(f"Post-upgrade check failed: {telegram.esc(h['name'])}")
        return False
    if not ok:
        failed_task = next((t for t, (e, _) in results.items() if e != "runner_on_ok"), "unknown task")
        db.update("linux_hosts", host_id, status="error", error=f"Update failed at: {failed_task}")
        job.log(f"!!! {h['name']}: update FAILED at '{failed_task}'")
        telegram.notify(f"❌ <b>{telegram.esc(h['name'])}</b>: update failed at <i>{telegram.esc(failed_task)}</i> (job #{job.id})")
    else:
        job.log(f"--- {h['name']}: update complete ---")
    return ok


REBOOT_LABEL = {"always": "always", "required": "only if required", "never": "no"}


def _plan_text(host_ids, reboot_mode):
    lines = []
    for hid in host_ids:
        h, g = _host_and_group(hid)
        if not h:
            continue
        rm = reboot_mode or (g or {}).get("reboot_mode", "always")
        will = {"always": "reboot", "never": "no reboot",
                "required": "reboot" if h["reboot_required"] else "reboot if needed"}[rm]
        sec = f", {h['security_count']} sec" if h["security_count"] else ""
        lines.append(f"• <b>{telegram.esc(h['name'])}</b>: {h['pending_count'] or 0} pkgs{sec} — {will}")
    return "\n".join(lines)


def _effective_mode(hid, reboot_mode):
    h, g = _host_and_group(hid)
    return reboot_mode or (g or {}).get("reboot_mode", "always")


def update_batch(job, host_ids, halt_on_failure=True, reboot_mode=None, approval=False, label="Update", group_id=None):
    """One host at a time. reboot_mode None = each host's group policy.

    approval=True and scope 'batch'   -> file an approval for the whole thing and stop (deferred).
    approval=True and scope 'reboots' -> upgrade + containers now WITHOUT rebooting, then file an
                                         approval for the reboot phase (reboot -> wait -> autoremove).
    """
    key = f"linux-g{group_id}" if group_id else None
    if approval and telegram.cfg()["scope"] == "batch":
        approvals.create(job, f"{label}: {len(host_ids)} server(s)",
                         "Update one at a time:\n" + _plan_text(host_ids, reboot_mode),
                         {"fn": "linux_update", "ids": host_ids, "halt": halt_on_failure,
                          "reboot_mode": reboot_mode, "label": label, "group_id": group_id}, key)
        return approvals.DEFERRED
    defer_reboots = approval and reboot_mode != "never"
    job.log(f"Batch of {len(host_ids)} server(s), one at a time. Halt on failure: {halt_on_failure}. Reboot: "
            + ("held for approval" if defer_reboots else REBOOT_LABEL[reboot_mode] if reboot_mode else "per group policy"))
    results, all_ok = [], True
    for i, hid in enumerate(host_ids, 1):
        if job.cancelled:
            job.log("Batch cancelled - stopping before next host")
            break
        h = db.one("SELECT name FROM linux_hosts WHERE id=?", (hid,))
        if not h:
            continue
        job.log(f"[{i}/{len(host_ids)}] {h['name']}")
        ok = update_host(job, hid, "never" if defer_reboots else reboot_mode, autoremove=not defer_reboots)
        results.append((hid, h["name"], ok))
        if not ok:
            all_ok = False
            if halt_on_failure:
                job.log("Halting batch because a host failed. Remaining hosts were NOT touched.")
                break
    done = ", ".join(f"{'✅' if ok else '❌'} {telegram.esc(n)}" for _, n, ok in results)
    skipped = len(host_ids) - len(results)
    if not defer_reboots:
        telegram.notify(f"{'✅' if all_ok and not skipped else '⚠️'} <b>{telegram.esc(label)}</b> finished "
                        f"(job #{job.id})\n{done}" + (f"\n{skipped} not started" if skipped else ""))
        return all_ok

    # Reboot phase: only hosts that upgraded fine and actually need / are set to reboot.
    need, lines = [], []
    for hid, name, ok in results:
        if not ok:
            continue
        mode = _effective_mode(hid, reboot_mode)
        h = db.one("SELECT reboot_required, pending_count FROM linux_hosts WHERE id=?", (hid,))
        if mode == "always" or (mode == "required" and h["reboot_required"]):
            need.append(hid)
            lines.append(f"• <b>{telegram.esc(name)}</b>" + (" (reboot required)" if h["reboot_required"] else ""))
        else:
            reboot_host(job, hid, "never")  # nothing to reboot: just autoremove now
    telegram.notify(f"{'✅' if all_ok and not skipped else '⚠️'} <b>{telegram.esc(label)}</b>: upgrades done, "
                    f"no reboots yet (job #{job.id})\n{done}")
    if need:
        approvals.create(job, f"Reboot {len(need)} server(s) - {label}",
                         "Upgrades are installed. Can I reboot these, one at a time (then autoremove)?\n" + "\n".join(lines),
                         {"fn": "linux_reboot", "ids": need, "halt": halt_on_failure, "label": f"Reboots - {label}",
                          "group_id": group_id}, f"{key}-reboot" if key else None)
        return approvals.DEFERRED
    return all_ok


def reboot_host(job, host_id, reboot_mode="always"):
    h, g = _host_and_group(host_id)
    job.log(f"=== {'Rebooting' if reboot_mode != 'never' else 'Autoremove on'} {h['name']} ({h['address']}) ===")
    db.update("linux_hosts", host_id, status="updating", error=None)
    rc, unreachable, results = _run_playbook(job, h, "reboot.yml", {
        **_cmd_vars(h, g), "pp_reboot_mode": reboot_mode,
        "pp_reboot_timeout": int(db.get_setting("reboot_timeout", 900))})
    ok = rc == 0 and not unreachable
    post_ok = check_host(job, host_id)
    if ok and not post_ok:
        job.log("Post-upgrade status check failed")
        telegram.notify(f"Post-upgrade check failed: {telegram.esc(h['name'])}")
        return False
    if not ok:
        failed_task = next((t for t, (e, _) in results.items() if e != "runner_on_ok"), "unknown task")
        db.update("linux_hosts", host_id, status="error", error=f"Reboot phase failed at: {failed_task}")
        job.log(f"!!! {h['name']}: FAILED at '{failed_task}'")
        telegram.notify(f"❌ <b>{telegram.esc(h['name'])}</b>: reboot phase failed at <i>{telegram.esc(failed_task)}</i> (job #{job.id})")
    return ok


def reboot_batch(job, host_ids, halt_on_failure=True, only_required=False, label="Reboots"):
    job.log(f"Reboot phase for {len(host_ids)} server(s), one at a time")
    results, all_ok = [], True
    for i, hid in enumerate(host_ids, 1):
        if job.cancelled:
            break
        h = db.one("SELECT name FROM linux_hosts WHERE id=?", (hid,))
        if not h:
            continue
        job.log(f"[{i}/{len(host_ids)}] {h['name']}")
        ok = reboot_host(job, hid, "required" if only_required else "always")
        results.append((h["name"], ok))
        if not ok:
            all_ok = False
            if halt_on_failure:
                job.log("Halting: remaining servers were NOT rebooted.")
                break
    telegram.notify(f"{'✅' if all_ok and len(results) == len(host_ids) else '⚠️'} <b>{telegram.esc(label)}</b> "
                    f"finished (job #{job.id})\n" + ", ".join(f"{'✅' if ok else '❌'} {telegram.esc(n)}" for n, ok in results))
    return all_ok


def check_many(job, host_ids):
    ok = True
    for hid in host_ids:
        if job.cancelled:
            break
        ok = check_host(job, hid) and ok
    return ok


def forget_host_key(address, port):
    hk = paramiko.HostKeys(str(KNOWN_HOSTS)) if KNOWN_HOSTS.stat().st_size else paramiko.HostKeys()
    name = address if int(port) == 22 else f"[{address}]:{port}"
    if name in hk:
        del hk[name]
        hk.save(str(KNOWN_HOSTS))
        return True
    return False



CLEANUP_OPTIONS = {"dangling_images": "Dangling images", "unused_images": "Unused images (including tagged)",
                   "stopped_containers": "Stopped containers", "unused_networks": "Unused networks",
                   "build_cache": "Unused build cache", "unused_volumes": "Unused local volumes"}


def cleanup_policy():
    return db.get_setting("docker_cleanup", {**{k: k == "dangling_images" for k in CLEANUP_OPTIONS}, "hours": 168})


def cleanup_job(job, host_id, policy, approved=None, expected=None):
    import time
    h, _ = _host_and_group(host_id)
    if not h or not h["docker_enabled"]:
        job.log("Docker management is not enabled on this host")
        return False
    if expected and (h["address"] != expected["address"] or h["port"] != expected["port"] or time.time() > expected["expires"]):
        job.log("Host changed or preview expired while queued; create a new preview")
        return False
    payload = {"policy": policy}
    if approved is not None:
        payload["approved"] = approved
    rc, unreachable, results = _run_playbook(job, h, "cleanup.yml", {
        "pp_cleanup_b64": base64.b64encode(json.dumps(payload).encode()).decode(),
        "pp_cleanup_apply": approved is not None})
    ev, res = results.get("Docker cleanup", (None, {}))
    try:
        data = json.loads(res["stdout"])
    except (KeyError, ValueError):
        job.log("Cleanup did not return a valid result")
        return False
    if approved is None and rc == 0 and not unreachable:
        db.set_setting(f"cleanup_preview_{job.id}", {"host_id": host_id, "policy": policy,
                       "plan": data, "expires": time.time() + 900, "address": h["address"], "port": h["port"]})
        job.log(f"Preview: {len(data['items'])} resources. No deletion performed. Refresh job page to review and confirm.")
        for item in data["items"]:
            job.log(f"{item['kind']}: {item['name']} ({item['id']})")
        if data.get("cache") is not None:
            job.log("Build cache inventory (not an exact deletion list):\n" + data["cache"])
    elif approved is not None:
        for message in data.get("messages", []):
            job.log(message)
        job.log("Cleanup finished; individual image sizes are not guaranteed reclaimed bytes.")
    return rc == 0 and not unreachable
