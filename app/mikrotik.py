"""MikroTik RouterOS: enrollment, compliance checks and one-at-a-time upgrades.

Transport: REST API (RouterOS 7.1+) with SSH fallback (works on v6 and v7).
Upgrade flow per router: backup -> set channel -> check -> install package (router reboots)
-> wait/verify -> RouterBOARD firmware upgrade -> reboot -> wait/verify.
"""
import json
import re
import secrets
import string
import time
import threading
import hashlib
import base64
from . import rest_provision, rest_certificates, management_networks
from datetime import datetime

import httpx
import paramiko

from . import timezones, db, security, telegram, router_backups, router_policy, protocol_health
from .config import MT_SERVICE_USER

VERSION_RE = re.compile(r"(\d+\.\d+(?:\.\d+)?(?:(?:beta|rc)\d+)?)")


def _ver(s):
    m = VERSION_RE.search(s or "")
    return m.group(1) if m else (s or "")


class MTError(RuntimeError):
    pass


# ------------------------------------------------------------------ transports
class RestTransport:
    name = "rest"

    def __init__(self, dev, username, password):
        port = dev.get("rest_port") or (443 if dev.get("rest_scheme", "https") == "https" else 80)
        host = dev['address']
        if ':' in host and not host.startswith('['):
            host = '[' + host + ']'
        self.base = f"{dev.get('rest_scheme', 'https')}://{host}:{port}/rest"
        self.verified_https = bool(dev.get("verify_tls") and dev.get("rest_scheme", "https") == "https")
        self.certificate_expiry = None
        try:
            self.client = httpx.Client(auth=(username, password), verify=rest_provision.rest_certificates.tls_context(dev), timeout=20, trust_env=False,
                                      event_hooks={"response": [self._capture_expiry]})
        except Exception as exc:
            raise MTError(f"REST client initialization: {type(exc).__name__}") from None

    def _capture_expiry(self, response):
        if self.verified_https and self.certificate_expiry is None and response.status_code < 400:
            self.certificate_expiry = rest_certificates.peer_expiry(response)

    def _req(self, method, path, body=None, timeout=20):
        try:
            r = self.client.request(method, self.base + path, json=body, timeout=timeout)
        except httpx.HTTPError as e:
            raise MTError(f"REST {method} {path}: {e.__class__.__name__}: {e}") from None
        if r.status_code >= 400:
            try:
                detail = r.json().get("detail") or r.json().get("message")
            except ValueError:
                detail = r.text[:200]
            raise MTError(f"REST {method} {path} -> {r.status_code}: {detail}")
        if self.verified_https and self.certificate_expiry is None:
            self.certificate_expiry = rest_provision.rest_certificates.peer_expiry(r)
        return r.json() if r.content else None

    def protocol_rows(self, path, fields):
        return self.get(path + "?.proplist=" + ",".join(fields))

    def get(self, path):
        return self._req("GET", path)

    def cmd(self, path, body=None, timeout=60):
        return self._req("POST", path, body or {}, timeout=timeout)

    # --- operations
    def status(self):
        res = self.get("/system/resource")
        ident = self.get("/system/identity")
        upd = self.get("/system/package/update")
        try:
            rb = self.get("/system/routerboard")
        except MTError:
            rb = {}
        return _status(res.get("version"), res.get("board-name"), res.get("architecture-name"), res.get("uptime"),
                       ident.get("name"), upd.get("channel"), upd.get("installed-version"), upd.get("latest-version"),
                       rb.get("routerboard"), rb.get("model"), rb.get("serial-number"),
                       rb.get("current-firmware"), rb.get("upgrade-firmware"))

    def set_channel(self, ch):
        self.cmd("/system/package/update/set", {"channel": ch})

    def check_updates(self):
        try:
            self.cmd("/system/package/update/check-for-updates", {"once": ""}, timeout=90)
        except MTError:
            self.cmd("/system/package/update/check-for-updates", {"duration": "20s"}, timeout=90)

    def latest(self):
        return self.get("/system/package/update").get("latest-version")

    def backup_file(self, name, ext):
        if ext == "backup":
            self.cmd("/system/backup/save", {"name": name, "dont-encrypt": "yes"}, timeout=120)
        else:
            self.cmd("/export", {"file": name}, timeout=120)

    def install(self):
        try:
            self.cmd("/system/package/update/install", timeout=600)
        except MTError:
            pass  # connection usually drops when the router reboots

    def fw_upgrade(self):
        self.cmd("/system/routerboard/upgrade", timeout=120)

    def reboot(self):
        try:
            self.cmd("/system/reboot", timeout=15)
        except MTError:
            pass

    def ensure_user(self, name, password):
        users = self.get(f"/user?name={name}") or []
        if users:
            self._req("PATCH", f"/user/{users[0]['.id']}", {"password": password, "group": "full"})
        else:
            self._req("PUT", "/user", {"name": name, "group": "full", "password": password,
                                        "comment": "PatchPilot service account"})

    def close(self):
        self.client.close()


def hostkey_fingerprint(key):
    return 'SHA256:' + base64.b64encode(hashlib.sha256(key.asbytes()).digest()).decode().rstrip('=')


class ProvisionHostKeyPolicy(paramiko.MissingHostKeyPolicy):
    """Pin subsequent certificate-enrollment SSH sessions; first use is TOFU."""
    def __init__(self, expected):
        self.expected = expected

    def missing_host_key(self, client, hostname, key):
        if self.expected and hostkey_fingerprint(key) != self.expected:
            raise MTError('SSH provisioning host key changed; verify router identity before continuing')


class SshTransport:
    name = "ssh"

    def __init__(self, dev, username, password):
        self.client = paramiko.SSHClient()
        if dev.get('_provision_ssh'):
            self.client.set_missing_host_key_policy(ProvisionHostKeyPolicy(dev.get('rest_ssh_hostkey')))
        else:
            self.client.set_missing_host_key_policy(paramiko.AutoAddPolicy())  # preserve existing maintenance path
        try:
            self.client.connect(dev["address"], port=dev.get("ssh_port") or 22, username=username,
                                password=password, timeout=15, auth_timeout=20, banner_timeout=20,
                                look_for_keys=False, allow_agent=False)
        except Exception as e:  # noqa: BLE001
            self.client.close()
            raise MTError(f"SSH: {e}") from None

    def run(self, script, timeout=60):
        try:
            _, out, err = self.client.exec_command(script, timeout=timeout)
            text = out.read().decode(errors="replace")
            error = err.read().decode(errors="replace")
            if error.strip():
                raise MTError(error.strip()[:300])
        except Exception as e:  # noqa: BLE001
            raise MTError(f"SSH command failed: {e}") from None
        if "failure:" in text or "syntax error" in text or "expected end of command" in text:
            raise MTError(text.strip()[:300])
        return text

    def protocol_rows(self, path, fields):
        # Explicit allowlisted fields; never export secrets or full configurations.
        cmd = path.replace("/", " ").strip()
        values = ' . "|" . '.join(f'[:tostr ($r->"{field}")]' for field in fields)
        script = (f':foreach r in=[/{cmd} print as-value] do={{:put ("PPROW|" . {values})}};'
                  ':put "PPDONE";')
        out = self.run(script)
        if not any(line.strip() == "PPDONE" for line in out.splitlines()):
            raise MTError("protocol query did not complete")
        rows = []
        for line in out.splitlines():
            if line.startswith("PPROW|"):
                parts = line.split("|")[1:]
                if len(parts) != len(fields):
                    raise MTError("unexpected protocol query row")
                rows.append(dict(zip(fields, parts)))
        return rows

    def _gets(self, items):
        script = "".join(f':do {{:put ("PP|{k}|" . [{path}])}} on-error={{:put "PP|{k}|"}};' for k, path in items)
        out = self.run(script)
        return {m.group(1): m.group(2).strip() for m in re.finditer(r"PP\|([\w-]+)\|(.*)", out)}

    def status(self):
        v = self._gets([
            ("version", "/system resource get version"), ("board", "/system resource get board-name"),
            ("arch", "/system resource get architecture-name"), ("uptime", "/system resource get uptime"),
            ("identity", "/system identity get name"), ("channel", "/system package update get channel"),
            ("installed", "/system package update get installed-version"),
            ("latest", "/system package update get latest-version"),
            ("rb", "/system routerboard get routerboard"), ("model", "/system routerboard get model"),
            ("serial", "/system routerboard get serial-number"),
            ("fwc", "/system routerboard get current-firmware"), ("fwu", "/system routerboard get upgrade-firmware"),
        ])
        if not v.get("version"):
            raise MTError("SSH: could not read /system resource")
        return _status(v["version"], v.get("board"), v.get("arch"), v.get("uptime"), v.get("identity"),
                       v.get("channel"), v.get("installed"), v.get("latest"), v.get("rb"), v.get("model"),
                       v.get("serial"), v.get("fwc"), v.get("fwu"))

    def set_channel(self, ch):
        self.run(f"/system package update set channel={ch}")

    def check_updates(self):
        self.run("/system package update check-for-updates once", timeout=90)

    def latest(self):
        return self._gets([("latest", "/system package update get latest-version")]).get("latest")

    def backup_file(self, name, ext):
        if ext == "backup":
            self.run(f"/system backup save name={name} dont-encrypt=yes", timeout=120)
        else:
            self.run(f"/export file={name}", timeout=300)

    def install(self):
        try:
            self.run("/system package update install", timeout=600)
        except MTError:
            pass

    def fw_upgrade(self):
        self.run("/system routerboard upgrade", timeout=120)

    def reboot(self):
        try:
            self.run("/system reboot", timeout=15)
        except MTError:
            pass

    def ensure_user(self, name, password):
        self.run(f':if ([:len [/user find name="{name}"]] > 0) do={{/user set [find name="{name}"] '
                 f'password="{password}" group=full}} else={{/user add name="{name}" group=full '
                 f'password="{password}" comment="PatchPilot service account"}}')

    def close(self):
        self.client.close()


def _status(version, board, arch, uptime, identity, channel, installed, latest, rb, model, serial, fwc, fwu):
    is_rb = str(rb).lower() in ("true", "yes") if rb not in (None, "") else bool(fwc)
    return {"installed": _ver(installed or version), "latest": _ver(latest) if latest else "",
            "channel": channel or "", "board": board or "", "arch": arch or "", "uptime": uptime or "",
            "identity": identity or "", "routerboard": is_rb, "model": model or "", "serial": serial or "",
            "fw_current": fwc or "", "fw_upgrade": fwu or "", "major": _ver(version).split(".")[0]}


def connect(dev, username=None, password=None, log=None):
    if username is None:
        username, password = dev["username"], security.decrypt(dev["password_enc"])
    order = {"rest": [RestTransport], "ssh": [SshTransport]}.get(dev.get("transport"), [RestTransport, SshTransport])
    errors = []
    for cls in order:
        t = None
        try:
            t = cls(dev, username, password)
            t.status()  # proves it works
            return t
        except MTError as e:
            if t is not None:
                t.close()
            errors.append(str(e))
            if log and len(order) > 1:
                log(f"  {cls.name.upper()} not usable ({e}); trying fallback")
    raise MTError(" | ".join(errors))


def maintenance_device(dev):
    """Snapshot the global maintenance policy without changing inventory settings."""
    mode = db.get_setting('mt_maintenance_transport', 'ssh')
    if mode not in ('ssh', 'auto', 'rest'):
        mode = 'ssh'
    return dict(dev, transport=mode)


def upstream_latest(major, channel):
    """Ask MikroTik's update server directly (used when the router itself can't check)."""
    prefix = "NEWESTa7" if str(major) == "7" else "NEWEST6"
    r = httpx.get(f"https://upgrade.mikrotik.com/routeros/{prefix}.{channel}", timeout=15)
    r.raise_for_status()
    return r.text.split()[0]


# ------------------------------------------------------------------ jobs
def _group(dev):
    return (db.one("SELECT * FROM groups WHERE id=?", (dev["group_id"],)) if dev.get("group_id") else None) or {}


def _compliance(st, check_fw=True, approved=''):
    return router_policy.status(st, check_fw, approved)


def _refresh(job, t, dev, channel):
    t.set_channel(channel)
    latest = None
    try:
        t.check_updates()
        for _ in range(10):
            latest = t.latest()
            if latest:
                break
            time.sleep(3)
    except MTError as e:
        job.log(f"  router could not check for updates ({e})")
    st = t.status()
    if not st["latest"]:
        try:
            st["latest"] = upstream_latest(st["major"], channel)
            job.log(f"  router has no update info; MikroTik server says latest {channel} = {st['latest']}")
        except Exception as e:  # noqa: BLE001
            job.log(f"  could not reach upgrade.mikrotik.com either: {e}")
    return st


def _save_status(dev_id, st, g, transport_name=None):
    dev = db.one("SELECT * FROM mikrotik_devices WHERE id=?", (dev_id,)) or {}
    status = _compliance(st, bool(g.get("mt_firmware", 1)), router_policy.target(dev))
    db.update("mikrotik_devices", dev_id, board=st["board"], model=st["model"] or st["board"], arch=st["arch"],
              serial=st["serial"], installed=st["installed"], latest=st["latest"], channel=st["channel"],
              fw_current=st["fw_current"], fw_upgrade=st["fw_upgrade"], routerboard=int(st["routerboard"]),
              uptime=st["uptime"], last_check=db.now(),
              status="noncompliant" if status == "unknown" else status,
              error="Latest version unknown (router has no internet?)" if status == "unknown" else None)
    return status


_provision_lock = threading.Lock()


def provision_device(job, dev_id, diagnose=False, renew=False):
    # Both job lanes can request provisioning. Serialize certificate operations.
    with _provision_lock:
        return _provision_device(job, dev_id, diagnose, renew=renew) if renew else _provision_device(job, dev_id, diagnose)


def _provision_device(job, dev_id, diagnose=False, renew=False):
    original = db.one("SELECT * FROM mikrotik_devices WHERE id=?", (dev_id,))
    if not original or original.get('transport') not in ('auto', 'rest'):
        job.log('REST provisioning requires an Auto or REST device (SSH-only devices are unchanged)')
        return False
    dev = dict(original, rest_scheme='https', verify_tls=1)
    if original.get('rest_scheme') != 'https' and original.get('rest_port') in (None, 80):
        dev['rest_port'] = 443
    def probe():
        t = connect(dict(dev, transport='rest'))
        dev['_certificate_expiry'] = getattr(t,'certificate_expiry',None)
        t.close()
    result = 'unknown'
    ssh = None
    try:
        source = management_networks.source_for(dev['address'], db.get_setting('mt_rest_source', ''))
        job.log(f"  REST destination: {dev['address']}:{dev.get('rest_port') or 443}; configured router-visible source: {source or '(not set)'}")
        ssh = connect(dict(dev, transport='ssh', _provision_ssh=True))
        transport = ssh.client.get_transport()
        fingerprint = hostkey_fingerprint(transport.get_remote_server_key())
        if not dev.get('rest_ssh_hostkey') and not diagnose:
            db.update('mikrotik_devices', dev_id, rest_ssh_hostkey=fingerprint)
            job.log(f'  REST provisioning SSH identity pinned on first use: {fingerprint}')
        try:
            job.log(f'  SSH local socket source: {transport.sock.getsockname()[0]} (may be NATed by Docker/host)')
        except (AttributeError, OSError, TypeError):
            pass
        try:
            route = management_networks.route_to(transport.sock.getpeername()[0])
            if route:
                job.log('  Kernel route: ' + route)
        except (AttributeError, OSError, ValueError, TypeError):
            pass
        result = rest_provision.repair(dev, ssh, probe, job.log, source, diagnose, db.get_setting('mt_rest_mode', 'manual'), **({'renew':True} if renew else {}))
        if result == 'healthy' and not diagnose:
            db.update('mikrotik_devices', dev_id, rest_trust_pem=dev.get('rest_trust_pem'), rest_scheme='https', verify_tls=1, rest_port=dev.get('rest_port'), rest_pending_cert=None, rest_certificate_expiry=dev.get('_certificate_expiry'))
        elif dev.get('_recovered_assigned_trust') and not diagnose:
            db.update('mikrotik_devices', dev_id, rest_trust_pem=dev['rest_trust_pem'])
            job.log('  Verified existing certificate trust saved; connection still requires diagnosis')
    except Exception as e:
        result = f'provisioning failed: {rest_provision.failure_hint(e)}'
        if 'host key changed' in str(e):
            result = 'provisioning failed: SSH host key changed; verify router identity'
        elif isinstance(e, ValueError):
            result = 'provisioning failed: invalid or ambiguous management network profile'
    finally:
        if ssh is not None:
            ssh.close()
    if not diagnose:
        db.update('mikrotik_devices', dev_id, rest_status=result[:500], rest_attempt=time.time())
    job.log(f"  {dev['name']}: {result if result.lower().startswith('rest ') else 'REST ' + result}")
    return result == 'healthy' or diagnose and result.startswith('eligible:')

def provision_many(job, ids, diagnose=False, renew=False):
    ok = True
    for dev_id in ids:
        if job.cancelled:
            break
        ok = provision_device(job, dev_id, diagnose, **({'renew':True} if renew else {})) and ok
    return ok


def certificate_review(job, ids):
    from cryptography.hazmat.primitives import hashes
    ok = True
    for dev_id in ids:
        if job.cancelled:
            break
        dev = db.one('SELECT * FROM mikrotik_devices WHERE id=?', (dev_id,))
        if not dev:
            continue
        ssh = None
        try:
            ssh = connect(dict(dev, transport='ssh', _provision_ssh=True))
            try:
                fields = rest_provision.service_fields(ssh, ssh.status())
                assigned = rest_provision.read_service(ssh, fields[0])['certificate']
            except Exception:
                assigned = None
            job.log(f"{dev['name']}: assigned HTTPS certificate: {assigned or 'unresolved; do not remove certificates'}")
            for name, cert in rest_certificates.managed_inventory(ssh):
                job.log(f"  {name}: {'assigned to HTTPS' if name == assigned else 'HTTPS assignment unknown; do not delete' if assigned is None else 'not assigned to HTTPS; check other usages before deletion'}; expires {cert.not_valid_after_utc.date()}; SHA256 {cert.fingerprint(hashes.SHA256()).hex()}")
        except Exception as exc:
            ok = False
            job.log(f"{dev['name']}: certificate review failed ({rest_provision.failure_hint(exc)})")
        finally:
            if ssh is not None:
                ssh.close()
    return ok


def auto_provision(job, dev):
    if (dev.get('transport') == 'auto' and db.get_setting('mt_rest_auto', False)
            and time.time() - (dev.get('rest_attempt') or 0) >= 60 * int(db.get_setting('mt_rest_cooldown', 60))):
        return provision_device(job, dev['id'])
    return False


def check_device(job, dev_id, maintenance_dev=None):
    dev = db.one("SELECT * FROM mikrotik_devices WHERE id=?", (dev_id,))
    if maintenance_dev is not None:
        dev = dict(dev, transport=maintenance_dev["transport"])
    g = _group(dev)
    channel = g.get("mt_channel", "stable")
    job.log(f"=== Checking {dev['name']} ({dev['address']}) ===")
    try:
        t = connect(dev, log=job.log)
    except MTError as e:
        db.update("mikrotik_devices", dev_id, status="unreachable", error=str(e)[:500], last_check=db.now())
        job.log(f"  unreachable: {e}")
        return False
    if t.name == 'ssh':
        from . import jobs
        if maintenance_dev is None and not jobs.lane_busy('maint'):
            if auto_provision(job, dev):
                # Reload persisted trust before trying REST; retain a working SSH session on failure.
                refreshed = db.one('SELECT * FROM mikrotik_devices WHERE id=?', (dev_id,))
                try:
                    new_transport = connect(refreshed, log=job.log)
                except MTError:
                    pass
                else:
                    t.close()
                    t, dev = new_transport, refreshed
    if maintenance_dev is None:
        db.update('mikrotik_devices', dev_id, active_transport=t.name)
        if t.name == 'rest':
            expiry = getattr(t,'certificate_expiry',None)
            db.update('mikrotik_devices', dev_id, rest_status='healthy', **({'rest_certificate_expiry':expiry} if expiry else {}))
    try:
        st = _refresh(job, t, dev, channel)
    finally:
        t.close()
    status = _save_status(dev_id, st, g)
    router_policy.alert(st["latest"], telegram, job.log)
    job.log(f"  via {t.name.upper()}: RouterOS {st['installed']} (latest {channel}: {st['latest'] or '?'}), "
            f"firmware {st['fw_current'] or 'n/a'}/{st['fw_upgrade'] or 'n/a'} -> {status}")
    return True


def check_many(job, ids):
    ok = True
    for i in ids:
        if job.cancelled:
            break
        ok = check_device(job, i) and ok
    return ok


class RouterLost(MTError):
    """Router went down for a reboot and never came back. Always halts the rollout."""


def parse_uptime(s):
    """RouterOS uptime: '2w1d3h4m5s' (REST) or '1d03:04:05' / '03:04:05' (CLI) -> seconds."""
    s = (s or "").strip()
    total = 0
    for n, unit in re.findall(r"(\d+)([wdhms])", s.split(":")[0] if ":" in s else s):
        total += int(n) * {"w": 604800, "d": 86400, "h": 3600, "m": 60, "s": 1}[unit]
    m = re.search(r"(\d+):(\d+):(\d+)$", s)
    if m:
        total += int(m.group(1)) * 3600 + int(m.group(2)) * 60 + int(m.group(3))
    return total


def _wait_back(job, dev, condition, what="router"):
    """Wait for the router to reboot and come back with condition(status) true.

    Raises RouterLost if it never answers again within the timeout (router may be bricked /
    stuck booting / lost its config) - callers treat that as a hard stop for the whole rollout.
    """
    timeout = int(db.get_setting("mt_reboot_timeout", 900))
    start, went_down, last_st = time.time(), False, None
    time.sleep(15)
    while time.time() - start < timeout:
        try:
            t = connect(dev)
            last_st = t.status()
            t.close()
            if condition(last_st):
                job.log(f"  {what}: router back online after {int(time.time() - start)}s")
                return last_st
            if went_down:
                job.log(f"  router is answering but not ready yet (RouterOS {last_st['installed']})")
            elif time.time() - start > min(600, timeout * 0.6):
                raise MTError(f"router never rebooted for {what} (still on {last_st['installed']}) - did the download fail?")
        except RouterLost:
            raise
        except MTError as e:
            if "never rebooted" in str(e):
                raise
            if not went_down:
                job.log("  router is rebooting...")
            went_down = True
        time.sleep(10)
    if went_down and last_st is None or (went_down and not _reachable(dev)):
        raise RouterLost(f"router did not come back within {timeout}s after rebooting for {what}")
    raise MTError(f"timed out after {timeout}s waiting for {what}"
                  + (f" (router is up on {last_st['installed']})" if last_st else ""))


def _reachable(dev):
    try:
        connect(dev).close()
        return True
    except MTError:
        return False


def update_device(job, dev_id, target_version=None, rollout_id=None):
    """Returns True, False, or 'lost' (router didn't come back -> caller must stop everything).

    target_version pins the exact RouterOS version (staged rollouts): if the channel now offers
    something else, the router is NOT upgraded.
    """
    dev = db.one("SELECT * FROM mikrotik_devices WHERE id=?", (dev_id,))
    dev = maintenance_device(dev)
    g = _group(dev)
    channel = g.get("mt_channel", "stable")
    job.log(f"=== Updating {dev['name']} ({dev['address']}) channel={channel}"
            + (f", pinned to {target_version}" if target_version else "") + " ===")
    db.update("mikrotik_devices", dev_id, status="updating", error=None)
    job.log(f"  maintenance transport policy: {dev['transport'].upper()}")
    try:
        t = connect(dev, log=job.log)
        job.log(f"  maintenance connected via {t.name.upper()}")
        st = _refresh(job, t, dev, channel)
        router_policy.alert(st["latest"], telegram, job.log)
        try:
            target = router_policy.install_target(st["installed"], st["latest"], router_policy.target(dev), target_version)
        except ValueError as e:
            t.close()
            raise MTError(str(e)) from e
        baseline = None
        selected = [p for p in (g.get('mt_health_protocols') or '').split(',') if p in protocol_health.PROTOCOLS]
        if g.get('mt_health_enabled') and selected:
            try:
                if st['major'] != '7':
                    raise protocol_health.HealthError('protocol checks currently require RouterOS v7')
                baseline = protocol_health.snapshot(t, selected)
                job.log('  pre-upgrade protocol baseline: ' + ', '.join(f'{p}={len(v)} healthy' for p,v in baseline.items()))
            except protocol_health.HealthError as e:
                t.close()
                raise MTError(f'Pre-upgrade protocol check failed; upgrade skipped: {e}') from e
        if g.get("mt_backup", 1):
            ssh = None
            try:
                ssh = t if isinstance(t, SshTransport) else SshTransport(
                    dev, dev["username"], security.decrypt(dev["password_enc"]))
                # RouterOS REST has a hard 60-second command limit. Backup
                # generation can exceed it, and SSH is already required for SFTP.
                job.log("  backup generation via SSH; transfer via SFTP")
                with ssh.client.open_sftp() as sftp:
                    router_backups.archive(dev_id, ssh, sftp, job.log)
            except Exception as e:
                t.close()
                raise MTError(f"Pre-upgrade backup failed; upgrade skipped: {e}") from e
            finally:
                if ssh is not None and ssh is not t:
                    ssh.close()
        else:
            job.log("  pre-upgrade backup disabled by group policy")
        upgraded = False
        if target and st["installed"] != target:
            job.log(f"  installing RouterOS {target} (from {st['installed']}) - router will download and reboot")
            t.install()
            t.close()
            st = _wait_back(job, dev, lambda s: s["installed"] == target, what=f"RouterOS {target}")
            t = connect(dev)
            upgraded = True
        else:
            job.log(f"  RouterOS {st['installed']} requires no RouterOS installation")
        if g.get("mt_firmware", 1) and st["routerboard"] and st["fw_current"] and st["fw_current"] != st["fw_upgrade"]:
            fw = st["fw_upgrade"]
            job.log(f"  upgrading RouterBOARD firmware {st['fw_current']} -> {fw}, then rebooting")
            t.fw_upgrade()
            time.sleep(5)
            t.reboot()
            t.close()
            st = _wait_back(job, dev, lambda s: s["fw_current"] == fw, what=f"firmware {fw}")
            upgraded = True
        else:
            t.close()
        if baseline is not None:
            def capture():
                probe = None
                try:
                    probe = connect(dev)
                    return protocol_health.snapshot(probe, selected)
                except MTError as e:
                    raise protocol_health.HealthError(str(e)) from e
                finally:
                    if probe is not None:
                        probe.close()
            try:
                after = protocol_health.wait_recovery(baseline, capture, job.log,
                    timeout=int(g.get('mt_health_timeout') or 300), cancelled=lambda: job.cancelled)
                if rollout_id:
                    row = db.one('SELECT health_baselines FROM mt_rollouts WHERE id=?', (rollout_id,))
                    saved = json.loads(row['health_baselines'] or '{}')
                    saved[str(dev_id)] = baseline
                    db.update('mt_rollouts', rollout_id, health_baselines=json.dumps(saved))
                db.update('mikrotik_devices', dev_id, health_summary=json.dumps({'at':db.now(),'status':'passed','counts':{p:[len(v),len(after[p])] for p,v in baseline.items()}}))
            except protocol_health.HealthError as e:
                msg = f'Post-upgrade protocol check failed: {e}'
                job.log(msg)
                db.update('mikrotik_devices', dev_id, status='error', error=msg[:500], health_summary=json.dumps({'at':db.now(),'status':'failed','detail':str(e)[:1000]}))
                telegram.notify(f'Protocol recovery failed: {telegram.esc(dev["name"])}. Remaining routers halted. Job #{job.id}: {telegram.esc(str(e)[:500])}')
                return 'health_failed'
        _save_status(dev_id, st, g)
        db.update("mikrotik_devices", dev_id, last_update=db.now(),
                  **({"last_upgraded_at": time.time()} if upgraded else {}))
        # REST repair is a separate monitoring/provisioning task, not an upgrade step.
        if not check_device(job, dev_id, maintenance_dev=dev):
            job.log("Post-upgrade connectivity check failed")
            telegram.notify(f"Post-upgrade check failed: {telegram.esc(dev['name'])}")
            return "lost"
        final = db.one("SELECT * FROM mikrotik_devices WHERE id=?", (dev_id,))
        if final['status'] != 'compliant':
            job.log("Post-upgrade compliance verification failed")
            return False
        job.log(f"--- {dev['name']}: done ---")
        return True
    except RouterLost as e:
        job.log(f"!!! {dev['name']}: DID NOT COME BACK: {e}")
        db.update("mikrotik_devices", dev_id, status="unreachable", error=f"Lost during upgrade: {e}"[:500])
        telegram.notify(f"🚨 <b>{telegram.esc(dev['name'])}</b> ({telegram.esc(dev['address'])}) did not come back "
                        f"after rebooting. All further router updates are HALTED. (job #{job.id})")
        return "lost"
    except MTError as e:
        job.log(f"!!! {dev['name']}: FAILED: {e}")
        db.update("mikrotik_devices", dev_id, status="error", error=str(e)[:500])
        return False


def ordered(ids):
    """Sort router ids by the upgrade order set in the GUI (then name)."""
    if not ids:
        return []
    rows = db.q(f"SELECT id FROM mikrotik_devices WHERE id IN ({','.join('?' * len(ids))}) "
                "ORDER BY upgrade_order, name", list(ids))
    return [r["id"] for r in rows]


def _plan(ids, pins=None):
    lines = []
    for did in ids:
        d = db.one("SELECT * FROM mikrotik_devices WHERE id=?", (did,))
        if d:
            to = (pins or {}).get(_group(d).get("mt_channel", "stable")) or router_policy.target(d) or d["latest"] or "latest"
            lines.append(f"{len(lines) + 1}. <b>{telegram.esc(d['name'])}</b>: {telegram.esc(d['installed'] or '?')} → {telegram.esc(to)}")
    return "\n".join(lines)


def update_batch(job, ids, halt_on_failure=True, approval=False, label="Router update", group_id=None,
                 pins=None, rollout_id=None):
    """Upgrade routers one at a time in the configured order.

    A router that doesn't come back after a reboot ALWAYS stops the batch (and its rollout).
    pins: {channel: version} - only install those exact versions (staged rollouts).
    """
    from . import approvals
    ids = ordered(ids)
    if approval:
        approvals.create(job, f"{label}: {len(ids)} router(s)", "Upgrade one at a time, in this order "
                         "(each reboots):\n" + _plan(ids, pins),
                         {"fn": "mikrotik_update", "ids": ids, "halt": halt_on_failure, "label": label,
                          "group_id": group_id}, f"mt-g{group_id}" if group_id else None)
        return approvals.DEFERRED
    job.log(f"Router batch of {len(ids)}, one at a time in upgrade order. Halt on failure: {halt_on_failure} "
            "(a router that doesn't come back always halts)")
    ok_all, results, lost = True, [], False
    for i, did in enumerate(ids, 1):
        if job.cancelled:
            job.log("Batch cancelled")
            break
        d = db.one("SELECT * FROM mikrotik_devices WHERE id=?", (did,))
        if not d:
            continue
        job.log(f"[{i}/{len(ids)}] {d['name']}")
        pin = (pins or {}).get(_group(d).get("mt_channel", "stable"))
        res = update_device(job, did, pin, rollout_id=rollout_id)
        results.append((d["name"], res is True))
        if res is not True:
            ok_all = False
            if res == 'health_failed':
                job.log('HARD STOP: protocol recovery failed. Remaining routers were NOT touched.')
                if rollout_id:
                    db.update('mt_rollouts', rollout_id, stage='halted', message=f"{d['name']} protocol recovery failed")
                break
            if res == "lost":
                lost = True
                job.log("HARD STOP: a router did not come back. Remaining routers were NOT touched.")
                if rollout_id:
                    db.update("mt_rollouts", rollout_id, stage="halted",
                              message=f"{d['name']} did not come back after reboot")
                break
            if halt_on_failure:
                job.log("Halting batch. Remaining routers were NOT touched.")
                break
    not_started = len(ids) - len(results)
    telegram.notify(f"{'✅' if ok_all and not not_started else '🚨' if lost else '⚠️'} <b>{telegram.esc(label)}</b> "
                    f"finished (job #{job.id})\n" + ", ".join(f"{'✅' if ok else '❌'} {telegram.esc(n)}" for n, ok in results)
                    + (f"\n{not_started} router(s) not started" if not_started else ""))
    return ok_all


# ------------------------------------------------------------------ staged rollouts (test routers first)
def _canary_split(ids):
    ids = ordered(ids)
    canary = {r["id"] for r in db.q(f"SELECT id FROM mikrotik_devices WHERE canary=1 AND id IN ({','.join('?' * len(ids))})", ids)} if ids else set()
    return [i for i in ids if i in canary], [i for i in ids if i not in canary]


def start_rollout(job, ids, label="Staged rollout", group_id=None, approval=False):
    """Stage 1: upgrade the test routers, then soak. Stage 2 is started later by rollout_tick()."""
    from . import approvals
    canaries, rest = _canary_split(ids)
    if not canaries:
        job.log("No test routers in this set - running a normal one-at-a-time batch instead.")
        return update_batch(job, ids, True, approval, label, group_id)
    soak = float(db.get_setting("mt_soak_hours", 24))
    if approval:
        approvals.create(job, f"{label}: {len(canaries)} test + {len(rest)} router(s)",
                         f"Stage 1 - test routers now:\n{_plan(canaries)}\n\nStage 2 after a {soak:g}h soak "
                         f"+ health check:\n{_plan(rest)}",
                         {"fn": "mikrotik_rollout", "ids": canaries + rest, "label": label, "group_id": group_id},
                         f"mt-g{group_id}" if group_id else None)
        return approvals.DEFERRED
    # Pin the version per channel from what the test routers are offered right now.
    pins = {}
    for did in canaries:
        dev = db.one("SELECT * FROM mikrotik_devices WHERE id=?", (did,))
        ch = _group(dev).get("mt_channel", "stable")
        try:
            t = connect(maintenance_device(dev))
            st = _refresh(job, t, dev, ch)
            t.close()
        except MTError as e:
            job.log(f"Test router {dev['name']} unreachable ({e}) - rollout not started.")
            return False
        try:
            desired = router_policy.install_target(st["installed"], st["latest"], router_policy.target(dev))
        except ValueError as e:
            job.log(str(e))
            return False
        if desired:
            if ch in pins and pins[ch] != desired:
                job.log("Different targets in the same channel; use individual upgrades for testing.")
                return False
            pins[ch] = desired
    rest_channels = {_group(db.one("SELECT * FROM mikrotik_devices WHERE id=?", (i,))).get("mt_channel", "stable") for i in rest}
    missing = rest_channels - set(pins)
    if missing:
        job.log(f"No test router covers channel(s) {', '.join(missing)} - mark one as a test router first.")
        return False
    for did in rest:
        dev = db.one("SELECT * FROM mikrotik_devices WHERE id=?", (did,))
        approved = router_policy.target(dev)
        if approved and approved != pins.get(_group(dev).get("mt_channel", "stable")):
            job.log("Test and production targets differ; staged rollout not started. Upgrade test routers individually.")
            return False
    rid = db.ex("INSERT INTO mt_rollouts(label, pins, canary_ids, rest_ids, group_id, stage, soak_hours, created) "
                "VALUES (?,?,?,?,?, 'canary', ?, ?)", (label, json.dumps(pins), json.dumps(canaries),
                                                        json.dumps(rest), group_id, soak, db.now()))
    target = ", ".join(f"{v} ({k})" for k, v in pins.items())
    job.log(f"Rollout #{rid}: stage 1 - {len(canaries)} test router(s) to {target}; {len(rest)} router(s) wait.")
    ok = update_batch(job, canaries, True, False, f"Rollout #{rid} stage 1 (test routers)", group_id, pins, rid)
    if not ok:
        r = db.one("SELECT stage FROM mt_rollouts WHERE id=?", (rid,))
        if r["stage"] != "halted":
            db.update("mt_rollouts", rid, stage="halted", message="a test router failed in stage 1")
        telegram.notify(f"🛑 <b>Rollout #{rid}</b> halted in stage 1 - the other {len(rest)} router(s) were not touched.")
        return False
    now = time.time()
    db.update("mt_rollouts", rid, stage="soaking", canary_done_at=now, promote_after=now + soak * 3600,
              message=f"Test routers on {target}. Soaking until {timezones.local(now + soak * 3600):%a %d %b %H:%M %Z}.")
    telegram.notify(f"🧪 <b>Rollout #{rid}</b> stage 1 done: test routers on {telegram.esc(target)}. "
                    f"Soaking {soak:g}h, then health check before the other {len(rest)} router(s).")
    return True


def _health(job, rid):
    """Test routers must be reachable, on the pinned version, firmware current, and not have rebooted since."""
    r = db.one("SELECT * FROM mt_rollouts WHERE id=?", (rid,))
    pins, problems = json.loads(r["pins"]), []
    baselines = json.loads(r.get("health_baselines") or "{}")
    for did in json.loads(r["canary_ids"]):
        dev = db.one("SELECT * FROM mikrotik_devices WHERE id=?", (did,))
        if not dev:
            continue
        try:
            t = connect(maintenance_device(dev))
            try:
                st = t.status()
                baseline = baselines.get(str(did))
                if baseline is not None:
                    try:
                        after = protocol_health.snapshot(t, list(baseline))
                        problems.extend(f"{dev['name']}: {p}" for p in protocol_health.compare(baseline, after))
                    except protocol_health.HealthError as e:
                        problems.append(f"{dev['name']}: protocol check failed ({e})")
            finally:
                t.close()
        except MTError as e:
            problems.append(f"{dev['name']}: unreachable ({e})")
            continue
        want = pins.get(_group(dev).get("mt_channel", "stable"))
        up = parse_uptime(st["uptime"])
        since = time.time() - r["canary_done_at"]
        if want and st["installed"] != want:
            problems.append(f"{dev['name']}: running {st['installed']}, expected {want}")
        if st["routerboard"] and st["fw_current"] and st["fw_current"] != st["fw_upgrade"]:
            problems.append(f"{dev['name']}: firmware {st['fw_current']} != {st['fw_upgrade']}")
        if up and up + 300 < since:
            problems.append(f"{dev['name']}: rebooted unexpectedly during the soak (uptime {st['uptime']})")
        job.log(f"  {dev['name']}: {st['installed']}, uptime {st['uptime']} - "
                + ("OK" if not any(p.startswith(dev['name']) for p in problems) else "PROBLEM"))
    return problems


def promote_rollout(job, rid, skip_approval=False):
    """After the soak: health-check test routers, make sure the channel hasn't moved, then stage 2."""
    from . import approvals
    r = db.one("SELECT * FROM mt_rollouts WHERE id=?", (rid,))
    job.log(f"Rollout #{rid}: health check of test routers")
    problems = _health(job, rid)
    if problems:
        db.update("mt_rollouts", rid, stage="halted", message="; ".join(problems)[:500])
        job.log("Health check FAILED - stage 2 cancelled:\n  " + "\n  ".join(problems))
        telegram.notify(f"🛑 <b>Rollout #{rid}</b> halted after the soak:\n" + "\n".join(f"• {telegram.esc(p)}" for p in problems))
        return False
    pins = json.loads(r["pins"])
    rest = json.loads(r["rest_ids"])
    moved = _channel_moved(job, rest, pins)
    if moved:
        db.update("mt_rollouts", rid, stage="superseded", message=f"channel moved: {moved}")
        telegram.notify(f"🔄 <b>Rollout #{rid}</b>: MikroTik released a newer version during the soak ({telegram.esc(moved)}). "
                        "Starting a fresh rollout so the test routers try it first.")
        from . import jobs
        jobs.submit("maint-mikrotik", f"{r['label']} (re-test)", start_rollout,
                    json.loads(r["canary_ids"]) + rest, r["label"], r["group_id"], lane="maint")
        return True
    if not rest:
        db.update("mt_rollouts", rid, stage="done", message="test routers healthy; no other routers in this rollout")
        return True
    if db.get_setting("mt_promote", "approval") == "approval" and not skip_approval:
        db.update("mt_rollouts", rid, stage="awaiting_approval", message="test routers healthy - waiting for approval")
        approvals.create(job, f"Rollout #{rid} stage 2: {len(rest)} router(s)",
                         f"Test routers passed the {r['soak_hours']:g}h soak. Upgrade the rest, one at a time in this order?\n"
                         + _plan(rest, pins), {"fn": "mikrotik_promote", "rollout_id": rid, "group_id": r["group_id"]},
                         f"rollout-{rid}")
        return approvals.DEFERRED
    return run_stage2(job, rid)


def _channel_moved(job, ids, pins):
    """Return a description if the channel's latest differs from the pinned version, else ''."""
    for ch, ver in pins.items():
        try:
            dev = next((db.one("SELECT * FROM mikrotik_devices WHERE id=?", (i,)) for i in ids
                        if _group(db.one("SELECT * FROM mikrotik_devices WHERE id=?", (i,))).get("mt_channel", "stable") == ch), None)
            latest = None
            if dev:
                t = connect(maintenance_device(dev))
                t.set_channel(ch)
                t.check_updates()
                latest = t.latest()
                t.close()
            if not latest:
                major = ver.split(".")[0]
                latest = upstream_latest(major, ch)
            if latest and latest != ver:
                return f"{ch}: tested {ver}, now {latest}"
        except Exception as e:  # noqa: BLE001
            job.log(f"  could not confirm latest on {ch} ({e}); continuing with the pinned version")
    return ""


def run_stage2(job, rid):
    r = db.one("SELECT * FROM mt_rollouts WHERE id=?", (rid,))
    if r["stage"] not in ("soaking", "checking", "awaiting_approval", "approved"):
        job.log(f"Rollout #{rid} is '{r['stage']}' - not running stage 2")
        return False
    pins, rest = json.loads(r["pins"]), json.loads(r["rest_ids"])
    moved = _channel_moved(job, rest, pins)
    if moved:
        db.update("mt_rollouts", rid, stage="superseded", message=f"channel moved: {moved}")
        telegram.notify(f"🔄 <b>Rollout #{rid}</b>: {telegram.esc(moved)} - not rolling out an untested version. "
                        "Start a new rollout to test it.")
        return False
    db.update("mt_rollouts", rid, stage="rolling", message=f"stage 2: {len(rest)} router(s)")
    ok = update_batch(job, rest, True, False, f"Rollout #{rid} stage 2", r["group_id"], pins, rid)
    r = db.one("SELECT stage FROM mt_rollouts WHERE id=?", (rid,))
    if r["stage"] == "rolling":
        db.update("mt_rollouts", rid, stage="done" if ok else "halted",
                  message="all routers upgraded" if ok else "a router failed in stage 2")
    return ok


def rollout_tick():
    """Scheduler: start the post-soak health check for rollouts whose soak is over."""
    from . import jobs
    for r in db.q("SELECT id, label FROM mt_rollouts WHERE stage='soaking' AND promote_after <= ?", (time.time(),)):
        db.update("mt_rollouts", r["id"], stage="checking")
        jobs.submit("maint-mikrotik", f"Rollout #{r['id']} health check + stage 2", promote_rollout, r["id"], lane="maint")


def enroll(job, p):
    dev = {"address": p["address"].strip(), "transport": p.get("transport", "auto"),
           "rest_scheme": p.get("rest_scheme", "https"), "rest_port": int(p.get("rest_port") or 0) or None,
           "verify_tls": int(bool(p.get("verify_tls", True))), "ssh_port": int(p.get("ssh_port") or 22)}
    job.log(f"Connecting to {dev['address']} as {p['username']} ...")
    t = connect(dev, p["username"], p["password"], log=job.log)
    try:
        st = t.status()
        job.log(f"  connected via {t.name.upper()}: {st['identity']} - {st['board']} RouterOS {st['installed']}")
        if p.get("create_user", True):
            pw = "".join(secrets.choice(string.ascii_letters + string.digits) for _ in range(28))
            t.ensure_user(MT_SERVICE_USER, pw)
            job.log(f"  created/updated user '{MT_SERVICE_USER}' (group full) with a random password")
            user = MT_SERVICE_USER
        else:
            user, pw = p["username"], p["password"]
            job.log("  using the supplied account (stored encrypted)")
    finally:
        t.close()
    if user == MT_SERVICE_USER:
        t2 = connect(dev, user, pw)
        t2.close()
        job.log("  verified login with the service account; admin credentials discarded")
    existing = db.one("SELECT id FROM mikrotik_devices WHERE address=?", (dev["address"],))
    fields = dict(dev, name=p.get("name") or st["identity"] or dev["address"], username=user,
                  password_enc=security.encrypt(pw), group_id=p.get("group_id") or None,
                  enrolled_at=db.now(), status="new", error=None)
    if existing:
        dev_id = existing["id"]
    else:
        nxt = (db.one("SELECT MAX(upgrade_order) AS m FROM mikrotik_devices")["m"] or 0) + 10
        dev_id = db.ex("INSERT INTO mikrotik_devices(name, address, upgrade_order) VALUES (?,?,?)",
                       (fields["name"], dev["address"], nxt))
    db.update("mikrotik_devices", dev_id, **fields)
    return check_device(job, dev_id)
