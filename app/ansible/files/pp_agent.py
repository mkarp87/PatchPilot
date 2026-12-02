#!/usr/bin/env python3
"""PatchPilot host agent. Shipped to the target by Ansible's `script` module on every run
(nothing is installed permanently). Standard library only. Prints a single JSON document.

  check [--mode upgrade|dist-upgrade] [--docker]
  update-containers <base64-json-list>
"""
import base64
import json
import os
import re
import shutil
import subprocess
import sys
import time
from datetime import datetime

DOCKER = shutil.which("docker") or "/usr/bin/docker"
INST_RE = re.compile(r"^Inst (\S+) (?:\[([^\]]+)\] )?\((\S+) (.*)\)")


def run(cmd, timeout=600, check=False):
    p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    if check and p.returncode != 0:
        raise RuntimeError(f"{' '.join(cmd)} -> rc={p.returncode}: {p.stderr.strip() or p.stdout.strip()}")
    return p


def docker(*args, timeout=900, check=True):
    return run(["sudo", "-n", DOCKER, *args], timeout=timeout, check=check)


# ---------------------------------------------------------------- check
def os_release():
    info = {}
    try:
        with open("/etc/os-release") as f:
            for line in f:
                if "=" in line:
                    k, v = line.rstrip().split("=", 1)
                    info[k] = v.strip('"')
    except OSError:
        pass
    return info


def pending_packages(mode):
    env = dict(os.environ, LC_ALL="C")
    p = subprocess.run(["apt-get", "-s", "-o", "Debug::NoLocking=1", mode], capture_output=True, text=True, env=env)
    pkgs = []
    for line in p.stdout.splitlines():
        m = INST_RE.match(line)
        if m:
            name, old, new, rest = m.groups()
            pkgs.append({"name": name, "old": old or "", "new": new,
                         "security": "security" in rest.lower(), "new_install": old is None})
    kept = re.search(r"The following packages have been kept back:\n((?:\s+.+\n)+)", p.stdout)
    return pkgs, (kept.group(1).split() if kept else []), (p.stderr.strip() if p.returncode else "")


def discover_containers():
    ids = docker("ps", "-aq", "--no-trunc").stdout.split()
    if not ids:
        return []
    infos = json.loads(docker("inspect", *ids).stdout)
    image_ids = sorted({c["Image"] for c in infos})
    images = {}
    if image_ids:
        for im in json.loads(docker("image", "inspect", *image_ids, check=False).stdout or "[]"):
            images[im["Id"]] = im
    out = []
    for c in infos:
        labels = c["Config"].get("Labels") or {}
        im = images.get(c["Image"], {})
        out.append({
            "name": c["Name"].lstrip("/"),
            "id": c["Id"],
            "image": c["Config"]["Image"],
            "image_id": c["Image"],
            "state": c["State"]["Status"],
            "repo_digests": im.get("RepoDigests") or [],
            "compose_project": labels.get("com.docker.compose.project"),
            "compose_service": labels.get("com.docker.compose.service"),
            "compose_workdir": labels.get("com.docker.compose.project.working_dir"),
            "compose_files": labels.get("com.docker.compose.project.config_files"),
            "swarm": bool(labels.get("com.docker.swarm.service.name")),
        })
    return out


def cmd_check(args):
    mode = "dist-upgrade" if "dist-upgrade" in args else "upgrade"
    osr = os_release()
    pkgs, kept, apt_err = pending_packages(mode)
    with open("/proc/uptime") as f:
        uptime = int(float(f.read().split()[0]))
    reboot_pkgs = []
    if os.path.exists("/var/run/reboot-required.pkgs"):
        with open("/var/run/reboot-required.pkgs") as f:
            reboot_pkgs = sorted(set(f.read().split()))
    result = {
        "os": osr.get("PRETTY_NAME", "unknown"),
        "os_id": osr.get("ID", ""),
        "kernel": os.uname().release,
        "uptime_s": uptime,
        "pending": pkgs,
        "kept_back": kept,
        "apt_error": apt_err,
        "reboot_required": os.path.exists("/var/run/reboot-required"),
        "reboot_pkgs": reboot_pkgs,
        "docker_present": bool(shutil.which("docker")),
        "containers": [],
        "docker_error": "",
    }
    if "--docker" in args and result["docker_present"]:
        try:
            result["containers"] = discover_containers()
        except Exception as e:  # noqa: BLE001
            result["docker_error"] = str(e)
    print(json.dumps(result))


# ---------------------------------------------------------------- docker engine API via dial-stdio
def api(method, path, body=None, timeout=120):
    """One HTTP request to the Docker Engine API, tunnelled through `sudo docker system dial-stdio`.

    stdin is kept open until the whole response has arrived: closing it early makes the
    daemon treat the client as gone and cancel the request (HTTP 499).
    """
    import select
    data = json.dumps(body).encode() if body is not None else b""
    req = (f"{method} {path} HTTP/1.1\r\nHost: docker\r\nConnection: close\r\n"
           f"Content-Type: application/json\r\nContent-Length: {len(data)}\r\n\r\n").encode() + data
    p = subprocess.Popen(["sudo", "-n", DOCKER, "system", "dial-stdio"], stdin=subprocess.PIPE,
                         stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    p.stdin.write(req)
    p.stdin.flush()
    raw, deadline = b"", time.time() + timeout
    status, headers, payload = None, {}, b""
    try:
        while time.time() < deadline:
            r, _, _ = select.select([p.stdout], [], [], 1)
            if r:
                chunk = os.read(p.stdout.fileno(), 65536)
                if not chunk:
                    break
                raw += chunk
            if status is None and b"\r\n\r\n" in raw:
                head, _, _ = raw.partition(b"\r\n\r\n")
                lines = head.decode(errors="replace").split("\r\n")
                status = int(lines[0].split()[1])
                headers = {k.lower(): v.strip() for k, _, v in (ln.partition(":") for ln in lines[1:])}
            if status is not None:
                _, _, payload = raw.partition(b"\r\n\r\n")
                if "content-length" in headers and len(payload) >= int(headers["content-length"]):
                    break
                if headers.get("transfer-encoding", "").lower() == "chunked" and payload.endswith(b"0\r\n\r\n"):
                    break
                if status in (204, 304):
                    break
        else:
            raise RuntimeError(f"Docker API {method} {path}: timed out")
    finally:
        try:
            p.stdin.close()
        except OSError:
            pass
        try:
            p.wait(timeout=5)
        except subprocess.TimeoutExpired:
            p.kill()
    if status is None:
        raise RuntimeError(f"Docker API: no response ({p.stderr.read().decode(errors='replace').strip()})")
    if headers.get("transfer-encoding", "").lower() == "chunked":
        body_out, rest = b"", payload
        while rest:
            size_line, _, rest = rest.partition(b"\r\n")
            size = int(size_line.split(b";")[0] or b"0", 16)
            if size == 0:
                break
            body_out, rest = body_out + rest[:size], rest[size + 2:]
        payload = body_out
    parsed = None
    if payload:
        try:
            parsed = json.loads(payload)
        except ValueError:
            parsed = payload.decode(errors="replace")
    if status >= 400:
        msg = parsed.get("message") if isinstance(parsed, dict) else parsed
        raise RuntimeError(f"Docker API {method} {path} -> {status}: {msg}")
    return parsed


def _strip_image_defaults(cfg, img_cfg):
    """Drop values the container merely inherited from the OLD image, so the new image's defaults apply."""
    img_cfg = img_cfg or {}
    img_env = set(img_cfg.get("Env") or [])
    cfg["Env"] = [e for e in (cfg.get("Env") or []) if e not in img_env]
    for key in ("Cmd", "Entrypoint", "WorkingDir", "User", "Healthcheck", "StopSignal"):
        if cfg.get(key) == img_cfg.get(key):
            cfg.pop(key, None)
    img_labels = img_cfg.get("Labels") or {}
    cfg["Labels"] = {k: v for k, v in (cfg.get("Labels") or {}).items() if img_labels.get(k) != v}
    for key in ("ExposedPorts", "Volumes"):
        img_keys = set((img_cfg.get(key) or {}).keys())
        kept = {k: v for k, v in (cfg.get(key) or {}).items() if k not in img_keys}
        cfg[key] = kept or None
    return cfg


def recreate_standalone(name, log):
    info = json.loads(docker("inspect", name).stdout)[0]
    ref = info["Config"]["Image"]
    if ref.startswith("sha256:") or "@sha256:" in ref:
        log(f"{name}: image pinned by digest ({ref}), skipping")
        return "pinned"
    old_image_id = info["Image"]
    # Read the old image's defaults BEFORE pulling: the pull can untag/garbage-collect it.
    p = docker("image", "inspect", old_image_id, check=False)
    old_img_cfg = json.loads(p.stdout)[0].get("Config", {}) if p.returncode == 0 else None
    log(f"{name}: pulling {ref}")
    docker("pull", "-q", ref, timeout=1800)
    new_image_id = json.loads(docker("image", "inspect", ref).stdout)[0]["Id"]
    if new_image_id == old_image_id:
        log(f"{name}: already on latest image")
        return "current"

    short_id = info["Id"][:12]
    if old_img_cfg is None:
        log(f"{name}: WARNING old image metadata unavailable - keeping all current env/cmd as-is")
        cfg = dict(info["Config"])
    else:
        cfg = _strip_image_defaults(dict(info["Config"]), old_img_cfg)
    cfg["Image"] = ref
    if cfg.get("Hostname") == short_id:
        cfg.pop("Hostname", None)
    host_cfg = dict(info["HostConfig"])

    # Keep anonymous volumes (they would otherwise be replaced by fresh, empty ones).
    binds = list(host_cfg.get("Binds") or [])
    bound = {b.split(":")[1] for b in binds if ":" in b}
    bound |= {m.get("Target") for m in (host_cfg.get("Mounts") or [])}
    for m in info.get("Mounts", []):
        if m.get("Type") == "volume" and m.get("Destination") not in bound and re.fullmatch(r"[0-9a-f]{64}", m.get("Name", "")):
            binds.append(f"{m['Name']}:{m['Destination']}" + ("" if m.get("RW", True) else ":ro"))
    host_cfg["Binds"] = binds or None

    networks = info["NetworkSettings"].get("Networks") or {}
    net_mode = host_cfg.get("NetworkMode", "default")

    def endpoint(n):
        e = networks[n]
        return {"IPAMConfig": e.get("IPAMConfig"), "Links": e.get("Links"), "DriverOpts": e.get("DriverOpts"),
                "Aliases": [a for a in (e.get("Aliases") or []) if a not in (short_id, info["Id"])] or None}

    first, extra = None, []
    if not net_mode.startswith("container:") and net_mode not in ("host", "none") and networks:
        first = net_mode if net_mode in networks else next(iter(networks))
        extra = [n for n in networks if n != first]
    body = dict(cfg, HostConfig=host_cfg,
                NetworkingConfig={"EndpointsConfig": {first: endpoint(first)}} if first else None)

    was_running = info["State"]["Running"]
    backup = f"{name}-ppold-{int(time.time())}"
    docker("rename", name, backup)
    new_id = None
    try:
        new_id = api("POST", f"/containers/create?name={name}", body)["Id"]
        for n in extra:
            api("POST", f"/networks/{n}/connect", {"Container": new_id, "EndpointConfig": endpoint(n)})
        if was_running:
            docker("stop", backup, timeout=300)
            docker("start", new_id)
            time.sleep(5)
            state = json.loads(docker("inspect", new_id).stdout)[0]["State"]
            if not state["Running"] or state.get("Restarting"):
                raise RuntimeError(f"new container not running (status={state['Status']}, exit={state.get('ExitCode')})")
    except Exception as e:
        log(f"{name}: update failed, rolling back: {e}")
        if new_id:
            docker("rm", "-f", new_id, check=False)
        docker("rename", backup, name, check=False)
        if was_running:
            docker("start", name, check=False)
        raise
    docker("rm", backup, check=False)
    log(f"{name}: recreated on new image")
    return "updated"


def update_compose(group, log):
    project, workdir, files = group["project"], group["workdir"], group["files"]
    services = group["services"]
    base = ["compose", "-p", project]
    if workdir:
        base += ["--project-directory", workdir]
    for f in (files or "").split(","):
        if f.strip():
            base += ["-f", f.strip()]
    # Compose runs through sudo; validate in that same privilege context.
    p = docker(*base, "config", "--quiet", timeout=120, check=False)
    if p.returncode != 0:
        raise RuntimeError(f"compose configuration validation failed: {(p.stderr or p.stdout).strip()[-1500:]}")
    log(f"compose[{project}]: pulling {', '.join(services)}")
    p = docker(*base, "pull", *services, timeout=1800, check=False)
    if p.returncode != 0:
        raise RuntimeError(p.stderr.strip()[-800:])
    log(f"compose[{project}]: up -d {', '.join(services)}")
    p = docker(*base, "up", "-d", "--no-deps", *services, timeout=1800, check=False)
    log((p.stderr or p.stdout).strip()[-1500:])
    if p.returncode != 0:
        raise RuntimeError(f"compose up failed for {project}")


def cmd_update_containers(args):
    targets = json.loads(base64.b64decode(args[0]))
    messages, failed = [], []

    def log(m):
        messages.append(m)
        print(m, file=sys.stderr, flush=True)

    groups, standalone = {}, []
    for t in targets:
        if t.get("compose_project"):
            key = (t["compose_project"], t.get("compose_workdir"), t.get("compose_files"))
            groups.setdefault(key, []).append(t["compose_service"])
        else:
            standalone.append(t["name"])
    for (project, workdir, files), services in groups.items():
        try:
            update_compose({"project": project, "workdir": workdir, "files": files, "services": services}, log)
        except Exception as e:  # noqa: BLE001
            log(f"compose[{project}] FAILED: {e}")
            failed.append(project)
    for name in standalone:
        try:
            recreate_standalone(name, log)
        except Exception as e:  # noqa: BLE001
            log(f"{name} FAILED: {e}")
            failed.append(name)
    print(json.dumps({"messages": messages, "failed": failed}))
    sys.exit(1 if failed else 0)



def cleanup_plan(policy):
    """Conservative snapshot: resources referenced by any container are excluded."""
    cutoff = time.time() - int(policy["hours"]) * 3600
    def old(value):
        try:
            return datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp() <= cutoff
        except (ValueError, TypeError, AttributeError):
            return False
    def inspect(kind, *filters):
        ids = list(dict.fromkeys(docker(kind, "ls", "-q", *filters).stdout.split()))
        return json.loads(docker(kind, "inspect", *ids).stdout) if ids else []
    containers = inspect("container", "-a", "--no-trunc")
    images = {c["Image"] for c in containers}
    volumes = {m.get("Name") for c in containers for m in c.get("Mounts", []) if m.get("Type") == "volume"}
    networks = {n.get("NetworkID") for c in containers for n in (c.get("NetworkSettings", {}).get("Networks") or {}).values()}
    items = []
    def add(kind, ident, name, created, size=None):
        if old(created):
            items.append(dict(kind=kind, id=ident, name=name, created=created, size=size))
    if policy.get("stopped_containers"):
        for c in containers:
            if c["State"]["Status"] in ("exited", "dead", "created") and not (c["Config"].get("Labels") or {}).get("com.docker.swarm.service.name"):
                add("container", c["Id"], c["Name"], c["Created"])
    if policy.get("dangling_images") or policy.get("unused_images"):
        for im in inspect("image", "--no-trunc"):
            tags = [t for t in im.get("RepoTags") or [] if t != "<none>:<none>"]
            if im["Id"] not in images and (policy.get("unused_images") or not tags):
                add("image", im["Id"], ", ".join(tags) or "dangling", im["Created"], im.get("Size"))
    if policy.get("unused_networks"):
        for n in inspect("network", "--no-trunc"):
            if n["Id"] not in networks and not n.get("Containers") and n["Name"] not in ("bridge", "host", "none") and n.get("Scope") == "local" and not n.get("Ingress"):
                add("network", n["Id"], n["Name"], n.get("Created"))
    if policy.get("unused_volumes"):
        for v in inspect("volume"):
            if v["Name"] not in volumes and v.get("Driver") == "local" and v.get("Scope") == "local":
                add("volume", v["Name"], v["Name"], v.get("CreatedAt"))
    cache = None
    if policy.get("build_cache"):
        cache = docker("system", "df", "-v").stdout
    return {"items": sorted(items, key=lambda x: (x["kind"], x["id"])), "cache": cache}


def cmd_cleanup(args):
    payload = json.loads(base64.b64decode(args[0]))
    policy = payload["policy"]
    if "approved" not in payload:
        print(json.dumps(cleanup_plan(policy)))
        return
    approved = payload["approved"]
    messages, failed = [], []
    before = docker("system", "df", check=False)
    messages.append("Disk usage before:\n" + before.stdout.strip())
    for item in approved["items"]:
        # Recheck before each removal; never force deletion or remove volumes with containers.
        if item not in cleanup_plan({**policy, "build_cache": False})["items"]:
            messages.append(f"Skipped changed or in-use resource: {item['name']}")
            continue
        p = docker(item["kind"], "rm", *(["--no-prune"] if item["kind"] == "image" else []), item["id"], check=False)
        messages.append(f"{item['kind']} {item['name']}: {(p.stdout + p.stderr).strip()}")
        if p.returncode:
            failed.append(item["id"])
    if approved.get("cache") is not None:
        # Docker has no exact dry-run for builder prune. Confirmed policy only.
        p = docker("builder", "prune", "-a", "-f", "--filter", f"until={policy['hours']}h", check=False)
        messages.append("Build cache: " + (p.stdout + p.stderr).strip())
        if p.returncode:
            failed.append("build cache")
    after = docker("system", "df", check=False)
    messages.append("Disk usage after:\n" + after.stdout.strip())
    print(json.dumps({"messages": messages, "failed": failed}))
    sys.exit(1 if failed else 0)

if __name__ == "__main__":
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    {"check": cmd_check, "update-containers": cmd_update_containers, "cleanup": cmd_cleanup}[sys.argv[1]](sys.argv[2:])
