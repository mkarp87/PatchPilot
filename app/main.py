"""PatchPilot web app."""
import json
import os
import hashlib
import time
from datetime import datetime, timezone
from pathlib import Path

from fastapi import FastAPI, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from starlette.middleware.sessions import SessionMiddleware

from . import ip_access, management_networks, host_network, network_auth, bulk_router_settings, listener_settings
from .version import VERSION, BUILD_DATE
from . import approvals, db, jobs, linux, mikrotik, scheduler, security, telegram, vpn
from . import log_retention, router_backups, router_policy, protocol_health, timezones
from .config import SERVICE_USER, MT_SERVICE_USER, ensure_dirs

ensure_dirs()
db.init()
security.ensure_ssh_key()

app = FastAPI(title="PatchPilot", docs_url=None, redoc_url=None)
HERE = Path(__file__).parent
app.mount("/static", StaticFiles(directory=HERE / "static"), name="static")
tpl = Jinja2Templates(directory=HERE / "templates")
tpl.env.globals["release_version"] = VERSION
tpl.env.globals["release_build"] = BUILD_DATE
tpl.env.globals["app_js_version"] = hashlib.sha256((HERE / "static/app.js").read_bytes()).hexdigest()[:16]


# ------------------------------------------------------------------ template helpers
def _ago(iso):
    if not iso:
        return "never"
    try:
        dt = datetime.fromisoformat(iso)
    except ValueError:
        return iso
    s = int((datetime.now(timezone.utc) - dt).total_seconds())
    for unit, n in (("d", 86400), ("h", 3600), ("m", 60)):
        if s >= n:
            return f"{s // n}{unit} ago"
    return "just now"


def certificate_days(iso):
    if not iso:
        return None
    try:
        return (datetime.fromisoformat(iso) - datetime.now(timezone.utc)).days
    except (ValueError, TypeError):
        return None


def _uptime(sec):
    if sec is None:
        return "—"
    d, rem = divmod(int(sec), 86400)
    h, rem = divmod(rem, 3600)
    return f"{d}d {h}h" if d else f"{h}h {rem // 60}m"


tpl.env.filters["ago"] = _ago
tpl.env.filters["localtime"] = timezones.display
tpl.env.filters["uptime"] = _uptime
tpl.env.filters["certificate_days"] = certificate_days
tpl.env.filters["fromjson"] = lambda s: json.loads(s) if s else {}
tpl.env.globals["SERVICE_USER"] = SERVICE_USER
tpl.env.globals["MT_SERVICE_USER"] = MT_SERVICE_USER


def render(request, name, **ctx):
    ctx["network_csrf"] = network_auth.form_token(request)
    ctx["app_timezone"] = timezones.current().key
    ctx["running_jobs"] = db.q("SELECT id, title, status FROM jobs WHERE status IN ('running','queued','waiting') ORDER BY id")
    ctx["tg_approve_manual"] = bool(db.get_setting("tg_approve_manual", False))
    ctx["tg_on"] = telegram.enabled()
    ctx["pending_approvals"] = db.one("SELECT COUNT(*) AS n FROM approvals WHERE status='pending'")["n"]
    return tpl.TemplateResponse(request, name, ctx)


# ------------------------------------------------------------------ auth
OPEN_PATHS = ("/login", "/setup", "/static", "/healthz")


@app.middleware("http")
async def require_login(request: Request, call_next):
    path = request.url.path
    request.state.ip_authenticated = False
    request.state.actor = request.session.get("user")
    if path not in OPEN_PATHS and not path.startswith("/static/"):
        if not security.admin_exists():
            return RedirectResponse("/setup", 303)
        if not request.session.get("user"):
            host = request.client.host if request.client else None
            # A browser request from another origin must not inherit IP access.
            origin = request.headers.get("origin")
            safe_origin = request.headers.get("sec-fetch-site") not in ("cross-site", "same-site")
            if origin and origin != str(request.base_url).rstrip("/"):
                safe_origin = False
            if safe_origin and db.get_setting("web_ip_bypass", False) and ip_access.allowed(host, db.get_setting("web_ip_allowlist", "")):
                request.state.ip_authenticated = True
                request.state.actor = f"IP:{host}"
                return await call_next(request)
            if path.startswith("/api/"):
                return JSONResponse({"error": "not logged in"}, 401)
            return RedirectResponse("/login", 303)
    return await call_next(request)


# Added after the auth middleware so it wraps it (last added = outermost).
app.add_middleware(SessionMiddleware, secret_key=security.session_secret(), same_site="strict",
                   max_age=60 * 60 * 12, session_cookie="pp_session")


@app.get("/healthz")
def healthz():
    return {"ok": True, "version": VERSION, "build": BUILD_DATE}


@app.get("/setup", response_class=HTMLResponse)
def setup_page(request: Request):
    if security.admin_exists():
        return RedirectResponse("/login", 303)
    return tpl.TemplateResponse(request, "login.html", {"setup": True})


@app.post("/setup")
def setup_submit(request: Request, username: str = Form(...), password: str = Form(...), password2: str = Form(...)):
    if security.admin_exists():
        return RedirectResponse("/login", 303)
    if password != password2 or len(password) < 10:
        return tpl.TemplateResponse(request, "login.html", {"setup": True, "error": "Passwords must match and be at least 10 characters."})
    db.set_setting("admin_user", username.strip())
    db.set_setting("admin_hash", security.hash_password(password))
    request.session["user"] = username.strip()
    return RedirectResponse("/", 303)


@app.get("/login", response_class=HTMLResponse)
def login_page(request: Request):
    if not security.admin_exists():
        return RedirectResponse("/setup", 303)
    return tpl.TemplateResponse(request, "login.html", {})


@app.post("/login")
def login_submit(request: Request, username: str = Form(...), password: str = Form(...)):
    if username.strip() == db.get_setting("admin_user") and security.verify_password(password, db.get_setting("admin_hash")):
        request.session["user"] = username.strip()
        return RedirectResponse("/", 303)
    return tpl.TemplateResponse(request, "login.html", {"error": "Invalid username or password."}, status_code=401)


@app.post("/logout")
def logout(request: Request):
    request.session.clear()
    return RedirectResponse("/login", 303)


# ------------------------------------------------------------------ dashboard
@app.get("/", response_class=HTMLResponse)
def dashboard(request: Request):
    hosts = db.q("SELECT h.*, g.name AS group_name FROM linux_hosts h LEFT JOIN groups g ON g.id=h.group_id ORDER BY h.name")
    routers = db.q("SELECT d.*, g.name AS group_name, g.mt_channel, COALESCE(g.mt_firmware, 1) AS mt_firmware FROM mikrotik_devices d LEFT JOIN groups g ON g.id=d.group_id ORDER BY d.name")
    cstats = db.q("SELECT host_id, COUNT(*) AS total, SUM(update_status='outdated') AS outdated, "
                  "SUM(update_status='outdated' AND update_enabled=1) AS outdated_sel FROM containers GROUP BY host_id")
    cmap = {c["host_id"]: c for c in cstats}
    stats = {
        "hosts": len(hosts),
        "hosts_ok": sum(1 for h in hosts if h["status"] == "ok" and not h["reboot_required"]),
        "hosts_pending": sum(1 for h in hosts if (h["pending_count"] or 0) > 0),
        "pkgs": sum(h["pending_count"] or 0 for h in hosts),
        "security": sum(h["security_count"] or 0 for h in hosts),
        "reboot": sum(1 for h in hosts if h["reboot_required"]),
        "down": sum(1 for h in hosts if h["status"] in ("unreachable", "error")),
        "containers": sum(c["total"] or 0 for c in cstats),
        "containers_outdated": sum(c["outdated"] or 0 for c in cstats),
        "routers": len(routers),
        "routers_ok": sum(1 for r in routers if r["status"] == "compliant"),
        "routers_bad": sum(1 for r in routers if r["status"] == "noncompliant"),
        "routers_down": sum(1 for r in routers if r["status"] in ("unreachable", "error")),
        "certificates_expiring": sum(1 for r in routers if certificate_days(r.get("rest_certificate_expiry")) is not None and certificate_days(r.get("rest_certificate_expiry")) <= 30),
    }
    recent = db.q("SELECT id, kind, title, status, created, finished FROM jobs ORDER BY id DESC LIMIT 8")
    nxt = {k: v for k, v in scheduler.next_runs().items() if k.startswith("window-")}
    groups = {g["id"]: g for g in db.q("SELECT * FROM groups")}
    windows = sorted(((v, groups.get(int(k.split("-")[1]))) for k, v in nxt.items() if v), key=lambda x: x[0])
    tunnels = [dict(t, st=vpn.status(t)) for t in db.q("SELECT * FROM vpn_tunnels ORDER BY name")]
    return render(request, "dashboard.html", tunnels=tunnels, hosts=hosts, routers=routers, cmap=cmap, stats=stats,
                  recent=recent, windows=windows, network_info=management_networks.inspect(), host_controller=host_network.status(), host_mode=management_networks.host_network())


# ------------------------------------------------------------------ Linux servers
def _groups(kind):
    return db.q("SELECT * FROM groups WHERE kind=? ORDER BY name", (kind,))


def inventory_sections(devices, groups):
    """Keep inventory order within each group, including unassigned devices."""
    sections = {g['id']: dict(name=g['name'], members=[]) for g in groups}
    unassigned = dict(name='Ungrouped', members=[])
    for rank, device in enumerate(devices, 1):
        device['display_rank'] = rank
        sections.get(device.get('group_id'), unassigned)['members'].append(device)
    return [g for g in [*sections.values(), unassigned] if g['members']]


@app.get("/servers", response_class=HTMLResponse)
def servers(request: Request):
    hosts = db.q("SELECT h.*, g.name AS group_name FROM linux_hosts h LEFT JOIN groups g ON g.id=h.group_id ORDER BY g.name, h.name")
    cmap = {c["host_id"]: c for c in db.q(
        "SELECT host_id, COUNT(*) AS total, SUM(update_status='outdated') AS outdated, SUM(update_enabled) AS selected "
        "FROM containers GROUP BY host_id")}
    return render(request, "servers.html", hosts=hosts, groups=_groups("linux"), sections=inventory_sections(hosts, _groups("linux")), cmap=cmap,
                  pubkey=security.public_key())


@app.post("/servers/enroll")
def servers_enroll(name: str = Form(""), address: str = Form(...), port: int = Form(22), username: str = Form(...),
                   password: str = Form(""), sudo_password: str = Form(""), private_key: str = Form(""),
                   group_id: int = Form(None), docker_enabled: str = Form(None)):
    params = dict(name=name, address=address, port=port, username=username, password=password,
                  sudo_password=sudo_password or password, private_key=private_key.strip() or None,
                  group_id=group_id, docker_enabled=bool(docker_enabled))
    jid = jobs.submit("check-enroll", f"Enroll server {name or address}", linux.enroll, params)
    return RedirectResponse(f"/jobs/{jid}", 303)


def _reboot_mode(reboot, only_required):
    return "never" if not reboot else ("required" if only_required else "always")


@app.post("/servers/batch")
def servers_batch(action: str = Form(...), ids: list[int] = Form([]), halt: str = Form(None),
                  reboot: str = Form(None), reboot_required_only: str = Form(None), approval: str = Form(None)):
    if not ids:
        return RedirectResponse("/servers", 303)
    ordered = [r["id"] for r in db.q(f"SELECT id FROM linux_hosts WHERE id IN ({','.join('?' * len(ids))}) ORDER BY name", ids)]
    if action == "update":
        jid = jobs.submit("maint-linux", f"Update {len(ordered)} server(s)", linux.update_batch, ordered, bool(halt),
                          _reboot_mode(reboot, reboot_required_only), bool(approval), "Manual update", lane="maint")
    else:
        jid = jobs.submit("check-linux", f"Check {len(ordered)} server(s)", linux.check_many, ordered)
    return RedirectResponse(f"/jobs/{jid}", 303)


@app.get("/servers/{host_id}", response_class=HTMLResponse)
def server_detail(request: Request, host_id: int):
    h = db.one("SELECT h.*, g.name AS group_name FROM linux_hosts h LEFT JOIN groups g ON g.id=h.group_id WHERE h.id=?", (host_id,))
    if not h:
        raise HTTPException(404)
    containers = db.q("SELECT * FROM containers WHERE host_id=? ORDER BY compose_project IS NULL, compose_project, name", (host_id,))
    pending = json.loads(h["pending_json"] or "{}")
    hjobs = db.q("SELECT id, title, status, created FROM jobs WHERE title LIKE ? ORDER BY id DESC LIMIT 10", (f"%{h['name']}%",))
    return render(request, "server_detail.html", h=h, containers=containers, pending=pending,
                  groups=_groups("linux"), hjobs=hjobs)


@app.post("/servers/{host_id}/check")
def server_check(host_id: int):
    h = db.one("SELECT name FROM linux_hosts WHERE id=?", (host_id,))
    jid = jobs.submit("check-linux", f"Check {h['name']}", linux.check_host, host_id)
    return RedirectResponse(f"/jobs/{jid}", 303)


@app.post("/servers/{host_id}/update")
def server_update(host_id: int, reboot: str = Form(None), reboot_required_only: str = Form(None), approval: str = Form(None)):
    h = db.one("SELECT name FROM linux_hosts WHERE id=?", (host_id,))
    jid = jobs.submit("maint-linux", f"Update {h['name']}", linux.update_batch, [host_id], True,
                      _reboot_mode(reboot, reboot_required_only), bool(approval), f"Update {h['name']}", lane="maint")
    return RedirectResponse(f"/jobs/{jid}", 303)


@app.post("/servers/{host_id}/edit")
def server_edit(host_id: int, name: str = Form(...), group_id: int = Form(None)):
    db.update("linux_hosts", host_id, name=name.strip(), group_id=group_id)
    return RedirectResponse(f"/servers/{host_id}", 303)


@app.post("/servers/{host_id}/delete")
def server_delete(host_id: int, cleanup: str = Form(None), username: str = Form(""), password: str = Form(""),
                  sudo_password: str = Form("")):
    h = db.one("SELECT * FROM linux_hosts WHERE id=?", (host_id,))
    if cleanup and username:
        jid = jobs.submit("check-unenroll", f"Remove {h['name']} (with host cleanup)", linux.unenroll_cleanup,
                          host_id, username, password, sudo_password or password)
        return RedirectResponse(f"/jobs/{jid}", 303)
    db.ex("DELETE FROM linux_hosts WHERE id=?", (host_id,))
    return RedirectResponse("/servers", 303)


@app.post("/api/containers/{cid}/toggle")
async def container_toggle(cid: int, request: Request):
    body = await request.json()
    db.update("containers", cid, update_enabled=int(bool(body.get("enabled"))))
    return {"ok": True}


@app.post("/api/servers/{host_id}/containers/select")
async def containers_select(host_id: int, request: Request):
    body = await request.json()
    mode = body.get("mode")
    if mode == "all":
        db.ex("UPDATE containers SET update_enabled=1 WHERE host_id=? AND update_status!='swarm'", (host_id,))
    elif mode == "outdated":
        db.ex("UPDATE containers SET update_enabled=(update_status='outdated') WHERE host_id=?", (host_id,))
    else:
        db.ex("UPDATE containers SET update_enabled=0 WHERE host_id=?", (host_id,))
    return {"ok": True}


# ------------------------------------------------------------------ MikroTik
@app.get("/routers", response_class=HTMLResponse)
def routers(request: Request, msg: str = ""):
    devs = db.q("SELECT d.*, g.name AS group_name, g.mt_channel, COALESCE(g.mt_firmware, 1) AS mt_firmware FROM mikrotik_devices d LEFT JOIN groups g ON g.id=d.group_id ORDER BY d.upgrade_order, d.name")
    for d in devs:
        router_policy.decorate(d)
    rollouts = db.q("SELECT * FROM mt_rollouts ORDER BY id DESC LIMIT 10")
    names = {d["id"]: d["name"] for d in devs}
    for r in rollouts:
        r["canaries"] = [names.get(i, f"#{i}") for i in json.loads(r["canary_ids"] or "[]")]
        r["rest"] = [names.get(i, f"#{i}") for i in json.loads(r["rest_ids"] or "[]")]
        r["pins"] = json.loads(r["pins"] or "{}")
    return render(request, "routers.html", devs=devs, groups=_groups("mikrotik"), sections=inventory_sections(devs, _groups("mikrotik")), rollouts=rollouts,
                  global_target=db.get_setting("mt_compliance_version", ""), soak=db.get_setting("mt_soak_hours", 24), promote=db.get_setting("mt_promote", "approval"),
                  msg=msg, mt_reboot_timeout=db.get_setting("mt_reboot_timeout", 900),
                  maintenance_transport=db.get_setting("mt_maintenance_transport", "ssh"),
                  rest_mode=db.get_setting("mt_rest_mode", "manual"), rest_auto=db.get_setting("mt_rest_auto", False),
                  rest_source=db.get_setting("mt_rest_source", ""), rest_cooldown=db.get_setting("mt_rest_cooldown", 60))


@app.post("/routers/compliance")
def router_compliance(version: str = Form("")):
    version = version.strip()
    if version and not router_policy.version_key(version):
        raise HTTPException(400, "Enter a RouterOS version such as 7.25.2, or leave blank for latest.")
    db.set_setting("mt_compliance_version", version)
    router_policy.recalculate()
    return RedirectResponse("/settings#global-router-settings", 303)


@app.post("/routers/{dev_id}/compliance")
def router_compliance_override(dev_id: int, version: str = Form("")):
    if not db.one("SELECT id FROM mikrotik_devices WHERE id=?", (dev_id,)):
        raise HTTPException(404)
    version = version.strip()
    if version and not router_policy.version_key(version):
        raise HTTPException(400, "Invalid RouterOS version")
    db.update("mikrotik_devices", dev_id, compliance_override=version or None)
    router_policy.recalculate()
    return RedirectResponse(f"/routers/{dev_id}", 303)


@app.post("/api/routers/order")
async def routers_order(request: Request):
    body = await request.json()
    for pos, did in enumerate(body.get("ids", [])):
        db.update("mikrotik_devices", int(did), upgrade_order=(pos + 1) * 10)
    return {"ok": True}


@app.post("/api/routers/{dev_id}/canary")
async def router_canary(dev_id: int, request: Request):
    body = await request.json()
    db.update("mikrotik_devices", dev_id, canary=int(bool(body.get("enabled"))))
    return {"ok": True}


@app.post("/rollouts/{rid}/promote")
def rollout_promote(rid: int):
    r = db.one("SELECT stage FROM mt_rollouts WHERE id=?", (rid,))
    if r and r["stage"] in ("soaking", "awaiting_approval"):
        for a in db.q("SELECT id FROM approvals WHERE group_key=? AND status='pending'", (f"rollout-{rid}",)):
            approvals.decide(a["id"], "superseded", "promoted from GUI")
        db.update("mt_rollouts", rid, stage="checking")
        jid = jobs.submit("maint-mikrotik", f"Rollout #{rid} health check + stage 2 (soak skipped)",
                          mikrotik.promote_rollout, rid, True, lane="maint")
        return RedirectResponse(f"/jobs/{jid}", 303)
    return RedirectResponse("/routers", 303)


@app.post("/rollouts/{rid}/cancel")
def rollout_cancel(rid: int):
    r = db.one("SELECT stage FROM mt_rollouts WHERE id=?", (rid,))
    if r and r["stage"] in ("soaking", "awaiting_approval", "checking", "canary", "approved"):
        db.update("mt_rollouts", rid, stage="cancelled", message="cancelled from the GUI")
        for a in db.q("SELECT id FROM approvals WHERE group_key=? AND status IN ('pending','later')", (f"rollout-{rid}",)):
            approvals.decide(a["id"], "superseded", "rollout cancelled")
    return RedirectResponse("/routers", 303)


@app.post("/routers/enroll")
def routers_enroll(name: str = Form(""), address: str = Form(...), transport: str = Form("auto"),
                   rest_scheme: str = Form("https"), rest_port: str = Form(""), verify_tls: str = Form(None),
                   ssh_port: int = Form(22), username: str = Form(...), password: str = Form(""),
                   group_id: int = Form(None), create_user: str = Form(None)):
    p = dict(name=name, address=address, transport=transport, rest_scheme=rest_scheme, rest_port=int(rest_port) if rest_port.strip() else None,
             verify_tls=bool(verify_tls), ssh_port=ssh_port, username=username, password=password,
             group_id=group_id, create_user=bool(create_user))
    jid = jobs.submit("check-enroll", f"Enroll router {name or address}", mikrotik.enroll, p)
    return RedirectResponse(f"/jobs/{jid}", 303)


@app.post("/routers/batch")
def routers_batch(request: Request, action: str = Form(...), ids: list[int] = Form([]), halt: str = Form(None), approval: str = Form(None),
                  csrf: str = Form(''), bulk_transport: str = Form(''), bulk_rest_port: str = Form(''), bulk_ssh_port: str = Form(''), bulk_secure: str = Form(''), bulk_group: str = Form(''), bulk_canary: str = Form('')):
    if not ids:
        return RedirectResponse("/routers", 303)
    if action in ('bulk-settings','rest-renew','cert-review'):
        try:
            network_auth.require(request, csrf)
            if action == 'bulk-settings':
                changes = bulk_router_settings.fields(bulk_transport,bulk_rest_port,bulk_ssh_port,bulk_secure,bulk_group,bulk_canary)
                count = bulk_router_settings.apply(ids,changes)
                router_policy.recalculate()
                network_audit(request,action,'success',f'{count} routers; fields: {", ".join(changes)}')
                return RedirectResponse('/routers?msg=Bulk+settings+saved',303)
            ordered = mikrotik.ordered(ids)
            if action == 'rest-renew':
                jid = jobs.submit('maint-rest',f'REST certificate renewal: {len(ordered)} routers',mikrotik.provision_many,ordered,False,True,lane='maint')
            else:
                jid = jobs.submit('maint-rest',f'REST certificate inventory: {len(ordered)} routers',mikrotik.certificate_review,ordered,lane='maint')
            return RedirectResponse(f'/jobs/{jid}',303)
        except ValueError as exc:
            from urllib.parse import quote
            return RedirectResponse('/routers?msg='+quote('Failed: '+str(exc)),303)
    ordered = mikrotik.ordered(ids)
    if action == 'secure-rest-settings':
        for dev_id in ordered:
            dev = db.one('SELECT * FROM mikrotik_devices WHERE id=?', (dev_id,))
            if not dev:
                continue
            port = dev.get('rest_port')
            if dev.get('rest_scheme') != 'https' and port in (None, 80):
                port = 443
            db.update('mikrotik_devices', dev_id, rest_scheme='https', verify_tls=1, rest_port=port)
        return RedirectResponse('/routers', 303)
    if action == "rollout":
        jid = jobs.submit("maint-mikrotik", f"Staged rollout: {len(ordered)} router(s)", mikrotik.start_rollout, ordered,
                          "Staged rollout", None, bool(approval), lane="maint")
    elif action in ("rest-provision", "rest-diagnose"):
        jid = jobs.submit("maint-rest", f"REST {action}: {len(ordered)} routers", mikrotik.provision_many, ordered, action == "rest-diagnose", lane="maint")
    elif action == "update":
        jid = jobs.submit("maint-mikrotik", f"Update {len(ordered)} router(s)", mikrotik.update_batch, ordered, bool(halt),
                          bool(approval), "Manual router update", lane="maint")
    else:
        jid = jobs.submit("check-mikrotik", f"Check {len(ordered)} router(s)", mikrotik.check_many, ordered)
    return RedirectResponse(f"/jobs/{jid}", 303)


@app.get("/routers/{dev_id}", response_class=HTMLResponse)
def router_detail(request: Request, dev_id: int):
    d = db.one("SELECT d.*, g.name AS group_name, g.mt_channel, COALESCE(g.mt_firmware, 1) AS mt_firmware FROM mikrotik_devices d LEFT JOIN groups g ON g.id=d.group_id WHERE d.id=?", (dev_id,))
    if not d:
        raise HTTPException(404)
    router_policy.decorate(d)
    djobs = db.q("SELECT id, title, status, created FROM jobs WHERE title LIKE ? ORDER BY id DESC LIMIT 10", (f"%{d['name']}%",))
    return render(request, "router_detail.html", d=d, groups=_groups("mikrotik"), djobs=djobs, backups=router_backups.list_backups(dev_id), health_summary=json.loads(d.get("health_summary") or "{}"))


@app.get("/routers/{dev_id}/backups/{name}/{ext}")
def router_backup_download(dev_id: int, name: str, ext: str):
    if not db.one("SELECT id FROM mikrotik_devices WHERE id=?", (dev_id,)):
        raise HTTPException(404)
    files = router_backups.backup_files(dev_id, name)
    if not files or ext not in files:
        raise HTTPException(404)
    try:
        handle = files[ext].open("rb")
    except FileNotFoundError:
        raise HTTPException(404)

    def chunks():
        with handle:
            while chunk := handle.read(65536):
                yield chunk

    return StreamingResponse(chunks(), media_type="application/octet-stream", headers={
        "Content-Disposition": f'attachment; filename="router-{dev_id}-{name}.{ext}"',
        "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff",
    })


@app.post("/routers/{dev_id}/check")
def router_check(dev_id: int):
    d = db.one("SELECT name FROM mikrotik_devices WHERE id=?", (dev_id,))
    jid = jobs.submit("check-mikrotik", f"Check {d['name']}", mikrotik.check_device, dev_id)
    return RedirectResponse(f"/jobs/{jid}", 303)


@app.post("/routers/{dev_id}/update")
def router_update(dev_id: int, approval: str = Form(None)):
    d = db.one("SELECT name FROM mikrotik_devices WHERE id=?", (dev_id,))
    jid = jobs.submit("maint-mikrotik", f"Update {d['name']}", mikrotik.update_batch, [dev_id], True,
                      bool(approval), f"Update {d['name']}", lane="maint")
    return RedirectResponse(f"/jobs/{jid}", 303)


@app.post("/routers/{dev_id}/edit")
def router_edit(dev_id: int, name: str = Form(...), group_id: int = Form(None), canary: str = Form(None),
                transport: str = Form("auto"),
                rest_scheme: str = Form("https"), rest_port: str = Form(""), verify_tls: str = Form(None),
                ssh_port: int = Form(22)):
    db.update("mikrotik_devices", dev_id, name=name.strip(), group_id=group_id, canary=int(bool(canary)), transport=transport,
              rest_scheme=rest_scheme, rest_port=int(rest_port) if rest_port.strip() else None, verify_tls=int(bool(verify_tls)), ssh_port=ssh_port)
    router_policy.recalculate()
    return RedirectResponse(f"/routers/{dev_id}", 303)


@app.post('/routers/{dev_id}/reset-rest-ssh-pin')
def reset_rest_ssh_pin(dev_id: int):
    db.update('mikrotik_devices', dev_id, rest_ssh_hostkey=None)
    return RedirectResponse(f'/routers/{dev_id}', 303)


@app.post('/routers/{dev_id}/reset-rest-issuance')
def reset_rest_issuance(dev_id: int):
    db.update('mikrotik_devices', dev_id, rest_pending_cert=None)
    return RedirectResponse(f'/routers/{dev_id}', 303)


@app.post("/routers/{dev_id}/delete")
def router_delete(dev_id: int):
    db.ex("DELETE FROM mikrotik_devices WHERE id=?", (dev_id,))
    return RedirectResponse("/routers", 303)


# ------------------------------------------------------------------ groups / windows
DAYS = ["mon", "tue", "wed", "thu", "fri", "sat", "sun"]


@app.get("/groups", response_class=HTMLResponse)
def groups_page(request: Request):
    gs = db.q("SELECT g.*, (SELECT COUNT(*) FROM linux_hosts WHERE group_id=g.id) + "
              "(SELECT COUNT(*) FROM mikrotik_devices WHERE group_id=g.id) AS members FROM groups g ORDER BY kind, name")
    nxt = scheduler.next_runs()
    return render(request, "groups.html", groups=gs, days=DAYS, nxt=nxt)


@app.post("/groups")
def group_create(name: str = Form(...), kind: str = Form(...)):
    db.ex("INSERT INTO groups(name, kind) VALUES (?,?)", (name.strip(), kind))
    return RedirectResponse("/groups", 303)


@app.post("/groups/{gid}")
async def group_save(gid: int, request: Request):
    f = await request.form()
    group = db.one("SELECT kind FROM groups WHERE id=?", (gid,))
    if not group:
        raise HTTPException(404)
    version = str(f.get("mt_compliance_override", "")).strip() if group["kind"] == "mikrotik" else ""
    if version and not router_policy.version_key(version):
        raise HTTPException(400, "Invalid RouterOS version")
    health = {}
    if group['kind'] == 'mikrotik':
        selected = [p for p in protocol_health.PROTOCOLS if f.get('health_'+p)]
        enabled = bool(f.get('mt_health_enabled'))
        try:
            timeout = int(f.get('mt_health_timeout', 300))
        except ValueError:
            raise HTTPException(400, 'Invalid protocol recovery timeout')
        if not 60 <= timeout <= 1800 or (enabled and not selected):
            raise HTTPException(400, 'Select protocols and a recovery timeout of 60–1800 seconds')
        health = dict(mt_health_enabled=int(enabled), mt_health_protocols=','.join(selected), mt_health_timeout=timeout)
    days = ",".join(d for d in DAYS if f.get(f"day_{d}")) or "sun"
    db.update("groups", gid, name=f.get("name", "").strip() or "Unnamed",
              window_enabled=int(bool(f.get("window_enabled"))), window_days=days,
              window_time=f.get("window_time") or "03:00",
              reboot_mode=_reboot_mode(f.get("reboot"), f.get("reboot_required_only")), upgrade_mode=f.get("upgrade_mode", "upgrade"),
              update_containers=int(bool(f.get("update_containers"))), halt_on_failure=int(bool(f.get("halt_on_failure"))),
              mt_channel=f.get("mt_channel", "stable"), mt_firmware=int(bool(f.get("mt_firmware"))),
              mt_backup=int(bool(f.get("mt_backup"))), mt_compliance_override=version or None, **health)
    router_policy.recalculate()
    scheduler.reload()
    return RedirectResponse("/groups", 303)


@app.post("/groups/{gid}/delete")
def group_delete(gid: int):
    g = db.one("SELECT kind FROM groups WHERE id=?", (gid,))
    if g and len(_groups(g["kind"])) > 1:
        db.ex("DELETE FROM groups WHERE id=?", (gid,))
        router_policy.recalculate()
        scheduler.reload()
    return RedirectResponse("/groups", 303)


# ------------------------------------------------------------------ jobs
@app.get("/jobs", response_class=HTMLResponse)
def jobs_page(request: Request, msg: str = ""):
    return render(request, "jobs.html", msg=msg, jobs=db.q("SELECT id, kind, title, status, created, started, finished FROM jobs ORDER BY id DESC LIMIT 200"))


@app.post("/jobs/clear")
def jobs_clear():
    count = jobs.clear_history()
    return RedirectResponse(f"/jobs?msg=Cleared+{count}+completed+jobs.+Active+jobs+and+approval-linked+history+preserved.", 303)


@app.get("/jobs/{job_id}", response_class=HTMLResponse)
def job_page(request: Request, job_id: int):
    j = db.one("SELECT id, kind, title, status, created, started, finished FROM jobs WHERE id=?", (job_id,))
    if not j:
        raise HTTPException(404)
    appr = db.q("SELECT * FROM approvals WHERE job_id=? ORDER BY id", (job_id,))
    for a in appr:
        a["buttons"] = approvals.buttons_for(a) if a["status"] == "pending" else []
    return render(request, "job.html", j=j, approvals=appr, cleanup_preview=db.get_setting(f"cleanup_preview_{job_id}") if j["kind"] == "maint-cleanup-preview" and j["status"] == "success" else None, now_ts=time.time())


@app.get("/approvals", response_class=HTMLResponse)
def approvals_page(request: Request, msg: str = ""):
    rows = db.q("SELECT * FROM approvals ORDER BY (status='pending') DESC, id DESC LIMIT 100")
    for a in rows:
        a["buttons"] = approvals.buttons_for(a) if a["status"] == "pending" else []
        if a["run_at"]:
            a["run_at_s"] = timezones.local(a["run_at"]).strftime("%a %d %b %H:%M %Z")
    return render(request, "approvals.html", rows=rows, msg=msg)


@app.post("/approvals/{aid}/{decision}")
def approval_decide(request: Request, aid: int, decision: str):
    if decision not in ("now", "noreboot", "later", "deny"):
        raise HTTPException(404)
    res = approvals.decide(aid, decision, f"{request.state.actor or 'admin'} (web)")
    from urllib.parse import quote
    a = db.one("SELECT fired_job_id FROM approvals WHERE id=?", (aid,))
    if a and a["fired_job_id"]:
        return RedirectResponse(f"/jobs/{a['fired_job_id']}", 303)
    return RedirectResponse(f"/approvals?msg={quote(res)}", 303)


@app.get("/api/jobs/{job_id}")
def job_api(job_id: int, offset: int = 0):
    j = db.one("SELECT status, substr(log, ?+1) AS chunk, length(log) AS size FROM jobs WHERE id=?", (offset, job_id))
    if not j:
        raise HTTPException(404)
    return {"status": j["status"], "chunk": j["chunk"] or "", "offset": j["size"] or 0}


@app.post("/jobs/{job_id}/cancel")
def job_cancel(job_id: int):
    jobs.cancel(job_id)
    return RedirectResponse(f"/jobs/{job_id}", 303)



# ------------------------------------------------------------------ VPN (WireGuard split tunnels)
@app.get("/vpn", response_class=HTMLResponse)
def vpn_page(request: Request, msg: str = "", err: str = ""):
    tunnels = db.q("SELECT * FROM vpn_tunnels ORDER BY name")
    for t in tunnels:
        t["st"] = vpn.status(t)
        t["public_key"] = vpn.public_from_private(security.decrypt(t["private_key_enc"]))
    return render(request, "vpn.html", tunnels=tunnels, msg=msg, err=err, host_mode=management_networks.host_network())


@app.post("/api/vpn/genkey")
def vpn_genkey():
    priv, pub = vpn.gen_keypair()
    return {"private_key": priv, "public_key": pub}


@app.post("/api/vpn/parse")
async def vpn_parse(request: Request):
    body = await request.json()
    data, notes = vpn.parse_conf(body.get("text", ""))
    if data["private_key"]:
        try:
            data["public_key"] = vpn.public_from_private(data["private_key"])
        except Exception:  # noqa: BLE001
            pass
    return {"data": data, "notes": notes}


def _vpn_redirect(msg="", err=""):
    from urllib.parse import urlencode
    return RedirectResponse("/vpn?" + urlencode({k: v for k, v in (("msg", msg), ("err", err)) if v}), 303)


@app.post("/vpn")
async def vpn_create(request: Request):
    if management_networks.host_network():
        return _vpn_redirect(err="Host networking: manage VPN tunnels on the host; app VPN writes are disabled.")
    form = await request.form()
    tid, errs = vpn.save(form, int(form["id"]) if form.get("id") else None)
    if errs:
        return _vpn_redirect(err=" ".join(errs))
    t = db.one("SELECT * FROM vpn_tunnels WHERE id=?", (tid,))
    if t["autostart"] or vpn.link_exists(vpn.iface(t)):
        try:
            mode = vpn.up(t)
            return _vpn_redirect(msg=f"Saved and connected '{t['name']}' ({mode} WireGuard).")
        except vpn.VPNError as e:
            db.update("vpn_tunnels", tid, last_error=str(e)[:500])
            return _vpn_redirect(err=f"Saved, but could not bring it up: {e}")
    return _vpn_redirect(msg=f"Saved '{t['name']}'.")


@app.post("/vpn/{tid}/up")
def vpn_up(tid: int):
    if management_networks.host_network():
        return _vpn_redirect(err="Host networking: manage VPN tunnels on the host; app VPN writes are disabled.")
    t = db.one("SELECT * FROM vpn_tunnels WHERE id=?", (tid,))
    try:
        mode = vpn.up(t)
        return _vpn_redirect(msg=f"'{t['name']}' is up ({mode} WireGuard).")
    except vpn.VPNError as e:
        db.update("vpn_tunnels", tid, last_error=str(e)[:500])
        return _vpn_redirect(err=str(e))


@app.post("/vpn/{tid}/down")
def vpn_down(tid: int):
    if management_networks.host_network():
        return _vpn_redirect(err="Host networking: manage VPN tunnels on the host; app VPN writes are disabled.")
    t = db.one("SELECT * FROM vpn_tunnels WHERE id=?", (tid,))
    vpn.down(t)
    db.update("vpn_tunnels", tid, autostart=0)
    return _vpn_redirect(msg=f"'{t['name']}' disconnected (autostart turned off).")


@app.post("/vpn/{tid}/delete")
def vpn_delete(tid: int):
    if management_networks.host_network():
        return _vpn_redirect(err="Host networking: manage VPN tunnels on the host; app VPN writes are disabled.")
    t = db.one("SELECT * FROM vpn_tunnels WHERE id=?", (tid,))
    vpn.down(t)
    db.ex("DELETE FROM vpn_tunnels WHERE id=?", (tid,))
    return _vpn_redirect(msg=f"Deleted '{t['name']}'.")


@app.post("/api/vpn/test")
async def vpn_test(request: Request):
    body = await request.json()
    target = (body.get("target") or "").strip()
    if not target:
        return {"error": "enter an IP or hostname"}
    res = vpn.route_get(target)
    names = {vpn.iface(t): t["name"] for t in db.q("SELECT id, name FROM vpn_tunnels")}
    res["tunnel"] = names.get(res.get("dev"))
    if body.get("port") is not None and body.get("port") != "":
        try:
            port = int(body["port"])
            if not 1 <= port <= 65535:
                raise ValueError()
        except (ValueError, TypeError, OverflowError):
            return {"error": "TCP port must be 1–65535"}
        if not res.get("error"):
            res["tcp"] = vpn.tcp_test(res.get("ip", target), port)
    return res


# ------------------------------------------------------------------ settings
@app.get("/settings", response_class=HTMLResponse)
def settings_page(request: Request, msg: str = ""):
    devs = db.q("SELECT d.*, g.name AS group_name, g.mt_channel, COALESCE(g.mt_firmware, 1) AS mt_firmware FROM mikrotik_devices d LEFT JOIN groups g ON g.id=d.group_id ORDER BY d.upgrade_order, d.name")
    for d in devs:
        router_policy.decorate(d)
    return render(request, "settings.html", devs=devs,
                  global_target=db.get_setting("mt_compliance_version", ""), soak=db.get_setting("mt_soak_hours", 24), promote=db.get_setting("mt_promote", "approval"),
                  mt_reboot_timeout=db.get_setting("mt_reboot_timeout", 900), maintenance_transport=db.get_setting("mt_maintenance_transport", "ssh"),
                  rest_mode=db.get_setting("mt_rest_mode", "manual"), rest_auto=db.get_setting("mt_rest_auto", False), rest_source=db.get_setting("mt_rest_source", ""), rest_cooldown=db.get_setting("mt_rest_cooldown", 60), rest_renew=db.get_setting("mt_rest_renew", False), ca_available=bool(db.get_setting("mt_rest_ca")), pubkey=security.public_key(), msg=msg, tg=telegram.cfg(),
                  web_ip_bypass=db.get_setting("web_ip_bypass", False), web_ip_allowlist=db.get_setting("web_ip_allowlist", ""),
                  web_bind=os.environ.get('PATCHPILOT_WEB_BIND', '0.0.0.0'), web_port=os.environ.get('PATCHPILOT_WEB_PORT','8080'),
                  requested_web_port=db.get_setting('web_listener_port'), web_port_notice=os.environ.get('PATCHPILOT_WEB_PORT_NOTICE',''), web_env_override=os.environ.get('PATCHPILOT_WEB_USE_ENV')=='1',
                  host_mode=management_networks.host_network(),
                  timezone_choices=timezones.choices(),
                  cleanup_policy=linux.cleanup_policy(), cleanup_options=linux.CLEANUP_OPTIONS,
                  log_retention_days=log_retention.retention_days(),
                  tg_token_set=bool(db.get_setting("tg_token")), chats=telegram.seen_chats(),
                  interval=db.get_setting("check_interval_hours", 6),
                  reboot_timeout=db.get_setting("reboot_timeout", 900))


@app.post('/settings/web-listener')
def save_web_listener(request: Request, csrf: str = Form(''), port: str = Form('')):
    from urllib.parse import quote
    try:
        network_auth.require(request,csrf)
        if not management_networks.host_network():
            raise ValueError('Host networking is required')
        if os.environ.get('PATCHPILOT_WEB_USE_ENV')=='1':
            raise ValueError('Deployment environment override is active')
        if db.one("SELECT 1 FROM jobs WHERE status IN ('running','queued','waiting') LIMIT 1"):
            raise ValueError('Wait for active jobs before changing listener settings')
        value = listener_settings.port_number(int(port)) if port.strip() else None
        if value is not None and value != int(os.environ.get('PATCHPILOT_WEB_PORT','8080')):
            controller = host_network.status()
            if controller.get('error'):
                raise ValueError(controller['error'])
            try:
                listener_settings.preflight(os.environ['PATCHPILOT_WEB_BIND'],value)
            except OSError:
                raise ValueError('Requested port cannot be bound on the LAN IP') from None
        db.set_setting('web_listener_port',value)
        network_audit(request,'web_listener','success',f'Next restart: {value if value is not None else "deployment default"}')
        msg = 'Listener preference saved. Restart the container from the console when no jobs are active.'
    except (ValueError,KeyError) as exc:
        msg = 'Failed: '+str(exc)
    return RedirectResponse('/settings?msg='+quote(msg)+'#web-listener',303)


@app.post("/settings")
def settings_save(check_interval_hours: float = Form(6, ge=0), reboot_timeout: int = Form(900, ge=120)):
    db.set_setting("check_interval_hours", check_interval_hours)
    db.set_setting("reboot_timeout", reboot_timeout)
    scheduler.reload()
    return RedirectResponse("/settings?msg=Saved#checks", 303)


@app.post("/routers/global-settings")
def routers_global_settings(mt_reboot_timeout: int = Form(900, ge=180), mt_soak_hours: float = Form(24, ge=0), mt_promote: str = Form("approval")):
    if mt_promote not in ("approval", "auto"):
        raise HTTPException(400, "Invalid rollout promotion policy")
    db.set_setting("mt_reboot_timeout", mt_reboot_timeout)
    db.set_setting("mt_soak_hours", mt_soak_hours)
    db.set_setting("mt_promote", mt_promote)
    scheduler.reload()
    return RedirectResponse("/settings?msg=Router+OS+settings+saved#global-router-settings", 303)


@app.post("/settings/ip-access")
def settings_ip_access(request: Request, allowlist: str = Form(""), enabled: str = Form(None)):
    # A real login session, rather than network-only trust, is required to change authentication policy.
    if not request.session.get("user"):
        return RedirectResponse("/login", 303)
    try:
        nets = ip_access.parse_allowlist(allowlist)
        if enabled and not nets:
            raise ValueError("empty allowlist")
    except ValueError:
        return RedirectResponse("/settings?msg=Invalid+IP+allowlist+error#ip-access", 303)
    db.set_setting("web_ip_bypass", False)
    db.set_setting("web_ip_allowlist", ", ".join(map(str, nets)))
    db.set_setting("web_ip_bypass", bool(enabled))
    return RedirectResponse("/settings?msg=IP+access+settings+saved#ip-access", 303)


@app.get('/routing', response_class=HTMLResponse)
def routing_page(request: Request, msg: str = ""):
    profiles = management_networks.profiles()
    controller = host_network.status()
    names = db.get_setting('management_isolation_interfaces', [])
    return render(request, 'routing.html', msg=msg, management_profiles=profiles,
                  management_installed=management_networks.installed_routes(),
                  host_controller=controller,
                  network_audit=db.q("SELECT * FROM network_audit ORDER BY id DESC LIMIT 30"),
                  management_info=management_networks.inspect(),
                  management_commands=management_networks.host_route_commands(profiles),
                  management_plan=management_networks.plan_status(profiles),
                  management_errors=db.get_setting('management_route_errors', []),
                  management_route_writes=management_networks.route_writes_enabled(),
                  host_mode=management_networks.host_network(),
                  isolation_names=', '.join(names), isolation_rules=management_networks.isolation_rules(names),
                  web_bind=os.environ.get('PATCHPILOT_WEB_BIND', '0.0.0.0'), web_port=os.environ.get('PATCHPILOT_WEB_PORT','8080'))


def network_audit(request, action, outcome, detail):
    db.ex('INSERT INTO network_audit(created,actor,action,outcome,detail) VALUES(?,?,?,?,?)',
          (db.now(), str(getattr(request.state, 'actor', None) or 'not signed in')[:100], str(action)[:80], outcome, str(detail)[:2000]))


def require_network_admin(request, csrf):
    network_auth.require(request, csrf)


@app.post('/routing/host-change')
def routing_host_change(request: Request, action: str = Form(...), csrf: str = Form(''), destination: str = Form(''), interface: str = Form(''), address: str = Form(''), enabled: str = Form(''), web: str = Form(''), ssh: str = Form('')):
    from urllib.parse import quote
    try:
        require_network_admin(request, csrf)
        if db.one("SELECT id FROM jobs WHERE status IN ('running','queued','waiting') LIMIT 1"):
            raise ValueError('Wait until all jobs finish before changing networking')
        if action == 'route_add':
            row = next((r for r in management_networks.profiles() if r['destination']==destination and r.get('scope')=='host' and r['gateway']),None)
            if not row:
                raise ValueError('Save a host route with a gateway first')
            host_network.call(action,row=row)
        elif action == 'route_remove':
            row = next((r for r in host_network.call('status')['state']['routes'] if r['destination']==destination),None)
            if not row:
                raise ValueError('Route not owned by PatchPilot')
            host_network.call(action,row=row)
        elif action in ('address_add','address_remove'):
            host_network.call(action,row={'interface':interface,'address':address})
        elif action in ('ipv6_disable','ipv6_enable','ipv6_set'):
            host_network.call('ipv6',interface=interface,disabled=not bool(enabled) if action=='ipv6_set' else action=='ipv6_disable')
        elif action == 'ipv6_global':
            if not management_networks.host_network() or ':' in os.environ.get('PATCHPILOT_WEB_BIND',''):
                raise ValueError('Global IPv6 changes require host mode and an IPv4 web listener')
            host_network.call('ipv6_global',disabled=bool(enabled))
        elif action == 'dhcp_policy':
            host_network.call('dhcp_policy',interface=interface,suppress=bool(enabled))
        elif action == 'access':
            host_network.call('access',interface=interface,web=bool(web),ssh=bool(ssh),web_port=int(os.environ.get('PATCHPILOT_WEB_PORT','8080')))
        else:
            raise ValueError('Invalid host network operation')
        msg = 'Host network change applied and recorded'
        network_audit(request,action,'success',destination or interface or address)
    except ValueError as exc:
        msg = 'Failed: '+str(exc)
        if network_auth.authorized(request):
            network_audit(request,action,'failed',f'{destination or interface}: {exc}')
    return RedirectResponse('/routing?msg='+quote(msg),303)


@app.post('/routing/isolation')
def routing_isolation(request: Request, interfaces: str = Form(''), csrf: str = Form('')):
    from urllib.parse import quote
    try:
        require_network_admin(request,csrf)
        names = management_networks.parse_isolation(interfaces)
        db.set_setting('management_isolation_interfaces', names)
        msg = 'Isolation plan saved; no host firewall rules changed'
    except ValueError as exc:
        msg = str(exc)
    return RedirectResponse('/routing?msg=' + quote(msg) + '#isolation', 303)


@app.get('/routing/isolation.nft')
def routing_isolation_download():
    from fastapi.responses import PlainTextResponse
    names = db.get_setting('management_isolation_interfaces', [])
    if not names:
        raise HTTPException(404, 'Save an isolation plan first')
    return PlainTextResponse(management_networks.isolation_rules(names), headers={'Content-Disposition': 'attachment; filename=patchpilot-isolation.nft', 'Cache-Control': 'no-store'})


@app.post('/routing/profiles')
@app.post('/settings/management-networks')
def settings_management_networks(request: Request, profiles: str = Form(''), csrf: str = Form(''), apply: str = Form('')):
    from urllib.parse import quote
    try:
        require_network_admin(request,csrf)
        rows = management_networks.parse_profiles(profiles)
        if len(rows) > 100:
            raise ValueError('Maximum 100 management profiles')
        db.set_setting('management_profiles', rows)
        msg = 'Management profiles saved; no routes changed'
        if apply:
            if db.one("SELECT id FROM jobs WHERE status IN ('running','queued','waiting') LIMIT 1"):
                raise ValueError('Saved only; wait until jobs finish before applying')
            selected = [r for r in rows if r.get('scope')=='host' and r['gateway']]
            results = host_network.call('route_apply_all',rows=selected)['results']
            failures = [r['destination']+': '+r['error'] for r in results if not r['ok']]
            msg = f'{len(results)-len(failures)}/{len(results)} host routes applied and recorded'
            if failures:
                msg += '; Failed: '+ '; '.join(failures)
        network_audit(request,'save and apply host routes' if apply else 'save route plan','partial' if apply and failures else 'success',msg)
    except ValueError as exc:
        msg = 'Failed: '+str(exc)
        if network_auth.authorized(request):
            network_audit(request,'save and apply host routes' if apply else 'save route plan','failed',msg)
    return RedirectResponse('/routing?msg=' + quote(msg) + '#saved-routes', 303)


@app.post('/routing/route')
@app.post('/settings/management-route')
def settings_management_route(request: Request, destination: str = Form(...), action: str = Form(...), csrf: str = Form('')):
    from urllib.parse import quote
    if db.one("SELECT id FROM jobs WHERE status IN ('running','queued','waiting') LIMIT 1"):
        return RedirectResponse('/routing?msg=Wait+until+all+jobs+finish+before+changing+routes#saved-routes', 303)
    try:
        require_network_admin(request,csrf)
        management_networks.change_route(destination, action)
        msg = 'Container route saved and verified'
    except ValueError as exc:
        msg = str(exc)
    return RedirectResponse('/routing?msg=' + quote(msg) + '#saved-routes', 303)


@app.post("/settings/maintenance-transport")
def settings_maintenance_transport(transport: str = Form("ssh")):
    if transport not in ("ssh", "auto", "rest"):
        return RedirectResponse("/settings?msg=Invalid+maintenance+transport#maintenance-transport", 303)
    db.set_setting("mt_maintenance_transport", transport)
    return RedirectResponse("/settings?msg=Maintenance+transport+saved#maintenance-transport", 303)


@app.post("/settings/rest")
def settings_rest(request: Request, mode: str = Form("manual"), source: str = Form(""), auto: str = Form(None), cooldown: int = Form(60, ge=15, le=1440), renew: str = Form(None), csrf: str = Form("")):
    import ipaddress
    from urllib.parse import quote
    try:
        network_auth.require(request, csrf)
    except ValueError as exc:
        return RedirectResponse('/settings?msg='+quote('Failed: '+str(exc))+'#rest',303)
    try:
        nets = [ipaddress.ip_network(x.strip(), strict=False) for x in source.split(',')] if source.strip() else []
        if any(n.prefixlen == 0 for n in nets):
            raise ValueError('unrestricted source')
    except ValueError:
        return RedirectResponse('/settings?msg=Invalid+REST+management+source#rest', 303)
    if mode not in ('manual', 'self', 'ca'):
        return RedirectResponse('/settings?msg=Invalid+certificate+mode#rest', 303)
    db.set_setting('mt_rest_mode', mode)
    db.set_setting('mt_rest_source', ','.join(map(str, nets)))
    db.set_setting('mt_rest_auto', bool(auto))
    db.set_setting('mt_rest_cooldown', cooldown)
    db.set_setting('mt_rest_renew', bool(renew) and mode in ('self','ca'))
    return RedirectResponse('/settings?msg=REST+settings+saved#rest', 303)


@app.get('/settings/rest/ca.crt')
def download_rest_ca():
    saved = db.get_setting('mt_rest_ca') or {}
    if not saved.get('cert'):
        raise HTTPException(404,'No PatchPilot CA has been created')
    from cryptography import x509
    from cryptography.hazmat.primitives import serialization
    pem = x509.load_pem_x509_certificate(saved['cert'].encode()).public_bytes(serialization.Encoding.PEM)
    from fastapi.responses import Response
    return Response(pem, media_type='application/x-pem-file',headers={'Content-Disposition':'attachment; filename="patchpilot-rest-ca.crt"','Cache-Control':'no-store'})


@app.post("/settings/timezone")
def settings_timezone(timezone_name: str = Form(...)):
    if timezone_name not in timezones.choices():
        return RedirectResponse("/settings?msg=Invalid+time+zone+error#timezone", 303)
    db.set_setting("timezone", timezone_name)
    scheduler.reload()
    return RedirectResponse("/settings?msg=Time+zone+saved#timezone", 303)


@app.post("/settings/log-retention")
def settings_log_retention(days: int = Form(..., ge=1, le=90)):
    db.set_setting("log_retention_days", days)
    scheduler.schedule_log_cleanup()
    return RedirectResponse("/settings?msg=Log+retention+saved#log-retention", 303)


@app.post("/settings/password")
def settings_password(request: Request, new: str = Form(...), new2: str = Form(...)):
    if not request.session.get("user"):
        return RedirectResponse("/login", 303)
    if new != new2 or len(new) < 10:
        return RedirectResponse("/settings?msg=New+passwords+must+match+and+be+10%2B+characters", 303)
    db.set_setting("admin_hash", security.hash_password(new))
    return RedirectResponse("/settings?msg=Password+changed", 303)


@app.post("/settings/telegram")
def settings_telegram(token: str = Form(""), chat_id: str = Form(""), allowed_users: str = Form(""),
                      expire_days: int = Form(7), scope: str = Form("reboots"), approve_scheduled: str = Form(None),
                      approve_manual: str = Form(None), notify: str = Form(None), clear_token: str = Form(None)):
    if clear_token:
        db.set_setting("tg_token", None)
    elif token.strip():
        db.set_setting("tg_token", security.encrypt(token.strip()))
    db.set_setting("tg_chat_id", chat_id.strip())
    db.set_setting("tg_allowed_users", allowed_users.strip())
    db.set_setting("tg_expire_days", max(0, expire_days))
    db.set_setting("tg_scope", scope if scope in ("reboots", "batch") else "reboots")
    db.set_setting("tg_approve_scheduled", bool(approve_scheduled))
    db.set_setting("tg_approve_manual", bool(approve_manual))
    db.set_setting("tg_notify", bool(notify))
    return RedirectResponse("/settings?msg=Telegram+settings+saved#telegram", 303)


@app.post("/settings/telegram/test")
def settings_telegram_test():
    try:
        telegram.send("👋 PatchPilot is connected. Send /status here any time for a fleet summary.")
        return RedirectResponse("/settings?msg=Test+message+sent#telegram", 303)
    except Exception as e:  # noqa: BLE001
        from urllib.parse import quote
        return RedirectResponse(f"/settings?msg={quote('Telegram error: ' + str(e))}#telegram", 303)


@app.post("/settings/forget-hostkey")
def settings_forget(address: str = Form(...), port: int = Form(22)):
    ok = linux.forget_host_key(address.strip(), port)
    return RedirectResponse(f"/settings?msg={'Host+key+removed' if ok else 'No+stored+key+for+that+host'}", 303)


# ------------------------------------------------------------------ startup
@app.on_event("startup")
def _startup():
    if not management_networks.host_network():
        vpn.ensure_autostart()
    management_networks.restore_routes()
    jobs.start_workers()
    telegram.start_poller()
    scheduler.start()


@app.post("/settings/docker-cleanup")
async def cleanup_settings(request: Request):
    form = await request.form()
    try:
        hours = int(form.get("hours", 168))
        if not 1 <= hours <= 87600:
            raise ValueError()
    except (ValueError, TypeError):
        raise HTTPException(400, "Minimum age must be 1–87600 hours")
    db.set_setting("docker_cleanup", {**{k: k in form for k in linux.CLEANUP_OPTIONS}, "hours": hours})
    return RedirectResponse("/settings?msg=Docker+cleanup+settings+saved#docker-cleanup", 303)


@app.post("/servers/{host_id}/cleanup-preview")
def cleanup_preview(host_id: int):
    h = db.one("SELECT * FROM linux_hosts WHERE id=?", (host_id,))
    if not h or not h["docker_enabled"]:
        raise HTTPException(404)
    jid = jobs.submit("maint-cleanup-preview", f"Docker cleanup preview: {h['name']}", linux.cleanup_job,
                      host_id, linux.cleanup_policy(), lane="maint")
    return RedirectResponse(f"/jobs/{jid}", 303)


@app.post("/jobs/{job_id}/cleanup-confirm")
def cleanup_confirm(job_id: int):
    key = f"cleanup_preview_{job_id}"
    with db.conn() as c:
        row = c.execute("SELECT value FROM settings WHERE key=?", (key,)).fetchone()
        j = c.execute("SELECT status,kind FROM jobs WHERE id=?", (job_id,)).fetchone()
        if not row or not j or j["status"] != "success" or j["kind"] != "maint-cleanup-preview":
            raise HTTPException(409, "Preview unavailable; create a new preview")
        preview = json.loads(row["value"])
        h = c.execute("SELECT * FROM linux_hosts WHERE id=?", (preview["host_id"],)).fetchone()
        if preview["expires"] < time.time() or not h or not h["docker_enabled"] or h["address"] != preview["address"] or h["port"] != preview["port"]:
            raise HTTPException(409, "Preview expired or host changed; create a new preview")
        c.execute("DELETE FROM settings WHERE key=?", (key,))
    jid = jobs.submit("maint-cleanup", f"Docker cleanup: {h['name']}", linux.cleanup_job,
                      preview["host_id"], preview["policy"], preview["plan"], expected={k: preview[k] for k in ("address", "port", "expires")}, lane="maint")
    return RedirectResponse(f"/jobs/{jid}", 303)


@app.get("/operations", response_class=HTMLResponse)
def operations_page(request: Request):
    from . import operations
    rows=operations.inventory()
    backups=[dict(r, archives=router_backups.list_backups(r['id'])) for r in rows if r['kind']=='MikroTik']
    return render(request, 'operations.html', storage=operations.storage(), rows=rows, backups=backups, daily_report=db.get_setting('ops_daily_report',False))


@app.get("/operations/inventory.csv")
def operations_csv():
    from . import operations
    return StreamingResponse(iter([operations.csv_report()]), media_type='text/csv', headers={'Content-Disposition':'attachment; filename=patchpilot-inventory.csv'})


@app.post("/operations/recovery")
def operations_recovery():
    import tempfile
    from . import operations
    from .config import DATA_DIR
    f=tempfile.TemporaryFile(dir=DATA_DIR)
    try:
        operations.recovery_export(f)
        f.seek(0)
    except Exception:
        f.close()
        raise
    def stream():
        with f:
            while chunk := f.read(65536):
                yield chunk
    return StreamingResponse(stream(), media_type='application/gzip', headers={'Content-Disposition':'attachment; filename=patchpilot-settings.tar.gz','Cache-Control':'no-store'})


@app.post('/operations/preferences')
def operations_preferences(daily: str = Form(None)):
    db.set_setting('ops_daily_report', bool(daily))
    return RedirectResponse('/operations',303)
