"""WireGuard client tunnels with split tunnelling, living inside the PatchPilot container.

Only the subnets in AllowedIPs are routed into the tunnel (a plain `ip route` per subnet, no
policy routing), so everything else - your LAN, the internet - keeps using the normal route.
Full-tunnel configs (0.0.0.0/0, ::/0) are refused on purpose.

Uses the kernel WireGuard module when available (Proxmox kernels have it), otherwise falls
back to wireguard-go (userspace; needs /dev/net/tun passed into the container).
"""
import base64
import ipaddress
import os
import re
import shutil
import socket
import subprocess
import time

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

from . import db, security


class VPNError(RuntimeError):
    pass


def iface(t):
    return f"ppwg{t['id']}"


# ------------------------------------------------------------------ keys
def gen_keypair():
    k = X25519PrivateKey.generate()
    priv = base64.b64encode(k.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw,
                                            serialization.NoEncryption())).decode()
    return priv, public_from_private(priv)


def public_from_private(priv_b64):
    raw = base64.b64decode(priv_b64.strip())
    if len(raw) != 32:
        raise VPNError("Private key must be 32 bytes, base64 encoded")
    k = X25519PrivateKey.from_private_bytes(raw)
    return base64.b64encode(k.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)).decode()


def _is_key(s):
    try:
        return len(base64.b64decode(s.strip(), validate=True)) == 32
    except Exception:  # noqa: BLE001
        return False


# ------------------------------------------------------------------ config parsing / validation
def parse_conf(text):
    """Parse a wg-quick style client .conf (one peer)."""
    sec, iface_kv, peer_kv, peers = None, {}, {}, 0
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        if line.startswith("["):
            sec = line.strip("[]").lower()
            if sec == "peer":
                peers += 1
            continue
        if "=" not in line:
            continue
        k, v = (x.strip() for x in line.split("=", 1))
        k = k.lower()
        target = iface_kv if sec == "interface" else peer_kv if sec == "peer" and peers == 1 else None
        if target is not None:
            target[k] = f"{target[k]}, {v}" if k in target and k in ("address", "allowedips") else v
    notes = []
    if peers > 1:
        notes.append("Config has more than one [Peer]; only the first was imported.")
    if "dns" in iface_kv:
        notes.append("DNS= was ignored (the container keeps its own resolver). Use IPs, or hostnames your LAN DNS resolves.")
    return {
        "private_key": iface_kv.get("privatekey", ""),
        "address": iface_kv.get("address", ""),
        "listen_port": iface_kv.get("listenport", ""),
        "mtu": iface_kv.get("mtu", "1420"),
        "peer_public_key": peer_kv.get("publickey", ""),
        "preshared_key": peer_kv.get("presharedkey", ""),
        "endpoint": peer_kv.get("endpoint", ""),
        "allowed_ips": peer_kv.get("allowedips", ""),
        "keepalive": peer_kv.get("persistentkeepalive", "25"),
    }, notes


def _split(s):
    return [x.strip() for x in re.split(r"[,\s]+", s or "") if x.strip()]


def validate(t):
    errs = []
    if not _is_key(t.get("private_key", "")):
        errs.append("Private key is missing or invalid.")
    if not _is_key(t.get("peer_public_key", "")):
        errs.append("Peer public key is missing or invalid.")
    if t.get("preshared_key") and not _is_key(t["preshared_key"]):
        errs.append("Preshared key is invalid.")
    for a in _split(t.get("address")):
        try:
            ipaddress.ip_interface(a)
        except ValueError:
            errs.append(f"Tunnel address '{a}' is not valid (e.g. 10.8.0.5/32).")
    if not _split(t.get("address")):
        errs.append("Tunnel address is required.")
    nets = []
    for a in _split(t.get("allowed_ips")):
        try:
            n = ipaddress.ip_network(a, strict=False)
        except ValueError:
            errs.append(f"Allowed IP '{a}' is not a valid subnet.")
            continue
        if n.prefixlen == 0:
            errs.append(f"'{a}' would send ALL traffic through the VPN. List only the subnets you need "
                        "(e.g. 10.20.0.0/16) - that's what keeps this a split tunnel.")
        nets.append(n)
    if not nets:
        errs.append("List at least one subnet to route through the tunnel.")
    ep = t.get("endpoint", "")
    m = re.fullmatch(r"\[?([^\]]+?)\]?:(\d+)", ep)
    if not m:
        errs.append("Endpoint must be host:port (e.g. vpn.example.com:51820).")
    else:
        try:
            ep_ip = ipaddress.ip_address(socket.getaddrinfo(m.group(1), None)[0][4][0])
            if any(ep_ip in n for n in nets):
                errs.append(f"The endpoint {ep_ip} is inside the tunnelled subnets - that would loop. Narrow AllowedIPs.")
        except socket.gaierror:
            errs.append(f"Can't resolve endpoint host '{m.group(1)}'.")
        except ValueError:
            pass
    return errs


# ------------------------------------------------------------------ interface control
def _run(cmd, input_=None, check=True):
    p = subprocess.run(cmd, input=input_, capture_output=True, text=True, timeout=30)
    if check and p.returncode != 0:
        raise VPNError(f"{' '.join(cmd[:4])}: {(p.stderr or p.stdout).strip()}")
    return p


def link_exists(name):
    return os.path.exists(f"/sys/class/net/{name}")


def _create_link(name):
    p = _run(["ip", "link", "add", "dev", name, "type", "wireguard"], check=False)
    if p.returncode == 0:
        return "kernel"
    kernel_err = p.stderr.strip()
    if shutil.which("wireguard-go") and os.path.exists("/dev/net/tun"):
        _run(["wireguard-go", name])
        for _ in range(20):
            if link_exists(name):
                return "userspace"
            time.sleep(0.1)
        raise VPNError("wireguard-go started but the interface did not appear")
    raise VPNError(f"WireGuard kernel module not available ({kernel_err}) and no /dev/net/tun for the "
                   "userspace fallback. On the Proxmox host run: modprobe wireguard")


def up(t):
    name = iface(t)
    if link_exists(name):
        down(t)
    mode = _create_link(name)
    try:
        priv = security.decrypt(t["private_key_enc"])
        _run(["wg", "set", name, "private-key", "/dev/stdin"] +
             (["listen-port", str(t["listen_port"])] if t.get("listen_port") else []), input_=priv)
        peer = ["wg", "set", name, "peer", t["peer_public_key"], "endpoint", t["endpoint"],
                "allowed-ips", ",".join(_split(t["allowed_ips"])),
                "persistent-keepalive", str(t.get("keepalive") or 0)]
        if t.get("preshared_key_enc"):
            _run(peer + ["preshared-key", "/dev/stdin"], input_=security.decrypt(t["preshared_key_enc"]))
        else:
            _run(peer)
        for a in _split(t["address"]):
            fam = "-6" if ":" in a else "-4"
            _run(["ip", fam, "address", "add", a, "dev", name])
        _run(["ip", "link", "set", "mtu", str(t.get("mtu") or 1420), "up", "dev", name])
        for n in _split(t["allowed_ips"]):
            fam = "-6" if ":" in n else "-4"
            _run(["ip", fam, "route", "replace", str(ipaddress.ip_network(n, strict=False)), "dev", name])
    except Exception:
        _run(["ip", "link", "del", "dev", name], check=False)
        raise
    db.update("vpn_tunnels", t["id"], last_error=None)
    return mode


def down(t):
    name = iface(t)
    if link_exists(name):
        _run(["ip", "link", "del", "dev", name], check=False)


def status(t):
    name = iface(t)
    st = {"iface": name, "up": link_exists(name), "handshake": None, "rx": 0, "tx": 0, "state": "down"}
    if not st["up"]:
        return st
    p = _run(["wg", "show", name, "dump"], check=False)
    lines = p.stdout.strip().splitlines()
    if len(lines) >= 2:
        f = lines[1].split("\t")
        hs = int(f[4]) if f[4].isdigit() else 0
        st.update(handshake=hs or None, rx=int(f[5]), tx=int(f[6]), endpoint=f[2])
        st["state"] = "connected" if hs and time.time() - hs < 180 else "waiting"
    else:
        st["state"] = "waiting"
    return st


_alerted = set()


def ensure_autostart():
    """Bring up autostart tunnels that are down (startup + watchdog). Telegram alert on failure/recovery."""
    from . import telegram, management_networks
    if management_networks.host_network():
        return
    for t in db.q("SELECT * FROM vpn_tunnels WHERE autostart=1"):
        if not link_exists(iface(t)):
            try:
                up(t)
                if t["id"] in _alerted:
                    _alerted.discard(t["id"])
                    telegram.notify(f"🟢 VPN <b>{telegram.esc(t['name'])}</b> is back up")
            except Exception as e:  # noqa: BLE001
                db.update("vpn_tunnels", t["id"], last_error=str(e)[:500])
                if t["id"] not in _alerted:
                    _alerted.add(t["id"])
                    telegram.notify(f"🔴 VPN <b>{telegram.esc(t['name'])}</b> could not connect: {telegram.esc(str(e)[:200])}")


def save(form, tunnel_id=None):
    """Create/update a tunnel from form data. Returns (id, errors)."""
    existing = db.one("SELECT * FROM vpn_tunnels WHERE id=?", (tunnel_id,)) if tunnel_id else None
    t = {k: (form.get(k) or "").strip() for k in
         ("name", "private_key", "address", "listen_port", "mtu", "peer_public_key", "preshared_key",
          "endpoint", "allowed_ips", "keepalive")}
    if existing and not t["private_key"]:
        t["private_key"] = security.decrypt(existing["private_key_enc"])
    if existing and not t["preshared_key"] and existing["preshared_key_enc"] and not form.get("clear_psk"):
        t["preshared_key"] = security.decrypt(existing["preshared_key_enc"])
    errs = validate(t)
    if errs:
        return None, errs
    fields = dict(name=t["name"] or t["endpoint"], private_key_enc=security.encrypt(t["private_key"]),
                  address=", ".join(_split(t["address"])), listen_port=int(t["listen_port"]) if t["listen_port"] else None,
                  mtu=int(t["mtu"] or 1420), peer_public_key=t["peer_public_key"],
                  preshared_key_enc=security.encrypt(t["preshared_key"]) if t["preshared_key"] else None,
                  endpoint=t["endpoint"], allowed_ips=", ".join(_split(t["allowed_ips"])),
                  keepalive=int(t["keepalive"] or 0), autostart=int(bool(form.get("autostart"))))
    if existing:
        tid = existing["id"]
    else:
        tid = db.ex("INSERT INTO vpn_tunnels(name, private_key_enc, address, peer_public_key, endpoint, allowed_ips, created) "
                    "VALUES ('', '', '', '', '', '', ?)", (db.now(),))
    db.update("vpn_tunnels", tid, **fields)
    return tid, []


# ------------------------------------------------------------------ diagnostics
def route_get(target):
    try:
        ip = socket.getaddrinfo(target, None)[0][4][0]
    except socket.gaierror:
        return {"error": f"cannot resolve {target}"}
    p = _run(["ip", "route", "get", ip], check=False)
    out = p.stdout.strip() or p.stderr.strip()
    dev = re.search(r"\bdev (\S+)", out)
    return {"ip": ip, "route": out, "dev": dev.group(1) if dev else None}


def tcp_test(target, port, timeout=4):
    start = time.time()
    try:
        with socket.create_connection((target, int(port)), timeout=timeout):
            return {"ok": True, "ms": int((time.time() - start) * 1000)}
    except OSError as e:
        return {"ok": False, "error": str(e)}
