# PatchPilot

A self-hosted web GUI for keeping **Debian/Ubuntu servers**, their **Docker containers** and **MikroTik routers** patched:
GUI enrollment, a compliance dashboard, one-at-a-time update batches, Telegram approvals, staged router rollouts,
and WireGuard split tunnels to reach sites behind a VPN. Ansible does the Linux work under the hood; you never have to touch it.

---

## 1. Deploy on Proxmox (Docker Compose in an LXC)

**On the Proxmox host** (once, for the VPN feature):
```bash
modprobe wireguard && echo wireguard > /etc/modules-load.d/wireguard.conf
```

**Create the LXC** (Debian 12, unprivileged is fine), e.g. 2 vCPU / 1 GB RAM / 8 GB disk, then enable:
*Options → Features → `nesting=1`, `keyctl=1`* (needed for Docker in an LXC).
A small Debian VM works just as well if you prefer.

**Inside the LXC:**
```bash
apt update && apt install -y curl git
curl -fsSL https://get.docker.com | sh
# copy this folder to /opt/patchpilot (scp / git), then:
cd /opt/patchpilot
nano docker-compose.yml        # optionally set initial TZ and bind to one LAN IP
docker compose up -d --build
```
Open `http://<lxc-ip>:8080` → create the admin account → you're in.

**Updating PatchPilot later:** replace the files, then `docker compose up -d --build`. Your data stays in `./data`.

**IPv6:** Disabled inside the PatchPilot container by default using Compose sysctls. To allow IPv6, remove the `sysctls` block from `docker-compose.yml` and recreate the container with `docker compose up -d --force-recreate`. IPv6 VPN endpoints and tunnel addresses require IPv6 to be enabled. Some restricted LXC environments may reject these sysctls.

**Back up `./data`.** It holds the database, the SSH private key PatchPilot uses for every server,
and `secret.key`, which encrypts router, VPN and Telegram secrets. Lose `secret.key` and those secrets can't be decrypted
(re-enroll routers / re-enter keys).

> **Don't enroll the host PatchPilot itself runs on into an update batch with reboots.** The reboot would kill the
> job mid-run. Patch that host by hand, or from a second PatchPilot.

---

## 2. Linux servers

**Enroll:** *Linux servers → Enroll server*. Give the address, an admin SSH login (password or private key) and the sudo password.
PatchPilot connects once with those and:

1. creates a `patchpilot` service account (no password at all, key login only) and installs its SSH key,
2. writes `/etc/sudoers.d/patchpilot`, validated with `visudo` first, allowing **only the exact commands it runs**:
   ```
   /usr/bin/apt-get -q -o DPkg::Lock::Timeout=600 update
   /usr/bin/apt-get -q -y ... upgrade | dist-upgrade | autoremove
   /usr/bin/dpkg --configure -a
   /usr/bin/systemctl reboot
   /usr/bin/docker            (only if "Manage Docker" is ticked)
   ```
3. installs `python3` / `sudo` if missing, then discards your credentials.

The host key is trusted on first use and pinned afterwards. If a server is rebuilt, use *Settings → Forget host key*.

> Docker access is root-equivalent by nature (anyone who can run `docker` can mount `/`). Untick "Manage Docker"
> on hosts where you don't need container updates.

**Dashboard:** pending packages, security updates, reboot-required, outdated containers, uptime and last check per server.
Checks run every 6h by default (Settings), or on demand.

**Update a batch:** tick servers → *Update selected one at a time*. Each server runs through:

`apt update → apt upgrade → reboot (optional) → wait until back + boot finished → apt autoremove → update the ticked containers → re-check`

- **Reboot after upgrade** is a checkbox, with an *only if the server says a reboot is required* option.
  Groups have the same defaults; scheduled windows use those.
- **Halt on first failure** stops the batch; remaining servers are untouched.

**Containers** are discovered automatically on each check. On a server's page, switch on the ones you want updated
("Select outdated" / "Select all" helpers). Image status comes from comparing the running image's digest with the
registry, without pulling. It works anonymously for Docker Hub, GHCR, lscr.io, quay.io and other public registries;
private ones show `unknown` but can still be updated.
- *Compose* containers: `docker compose pull` + `up -d --no-deps <service>` using the compose files recorded on the container.
- *Standalone* (`docker run`) containers: recreated with identical config (ports, volumes, anonymous volumes, env, networks,
  restart policy, labels), started, and **rolled back automatically** if the new one doesn't stay running.

---

## 3. MikroTik routers

**Enroll:** *MikroTik routers → Enroll router*. PatchPilot logs in with your admin account once, creates a dedicated
`patchpilot` user with a random 28-character password (stored encrypted), verifies it, and discards the admin password.
Connects over the **REST API** (RouterOS 7.1+, needs the `www-ssl` or `www` service) with automatic **SSH fallback**
(v6 and v7).

**Compliance** = running the latest version on the group's channel (stable / long-term / testing) **and** RouterBOARD
firmware matching. If the router can't reach MikroTik itself, PatchPilot asks `upgrade.mikrotik.com` directly.

**Each router upgrade:** optional backup (`.backup` + `.rsc` archived on the server) → install RouterOS → wait for it to come
back → firmware upgrade → reboot → verify.

- **Router backups:** enable or disable per group under Groups. Enabled backups require SSH/SFTP access even for REST-managed routers. Files are generated over SSH (including for REST maintenance) and downloaded one at a time, verified by size, and removed from the router before the firmware download. The last two complete pairs per router ID are stored in `./data/router-backups/<router-id>/` (container `/data/router-backups/`). Backup files are sensitive and stored unencrypted with restricted local permissions; protect the data volume. Transfer or cleanup failures stop that router's upgrade; incomplete server archives and any untransferred router files are retained for investigation. Existing router files are not automatically deleted.
- **Upgrade order:** drag rows on the Routers page. Every batch and rollout follows that order.
- **A router that doesn't come back stops everything**, whatever the halt setting, and sends an urgent Telegram alert.
  The timeout is *Settings → MikroTik reboot timeout* (default 15 min).
- **Staged rollouts:** switch on **Test** for a few easy-to-reach routers, select routers → *Staged rollout*:
  1. **Stage 1:** test routers are upgraded, and the exact version is **pinned** (e.g. `7.16.2` on stable).
  2. **Soak** (default 24h, Settings).
  3. **Health check:** each test router must be reachable, on the pinned version, firmware current, and **not have
     rebooted on its own** during the soak (checked via uptime).
  4. **Stage 2:** the rest, in your order. This waits for approval by default (or runs automatically; Settings).
     It installs only the pinned version. If MikroTik shipped something newer during the soak, stage 2 is
     **not** run. You're told, and a fresh rollout re-tests the new version on the test routers.

  *Promote now* skips the rest of a soak; *Cancel* stops a rollout. Maintenance windows on router groups run a
  staged rollout automatically if any member is a test router.

---

## 4. Telegram notifications & approvals

*Settings → Telegram*:
1. Message **@BotFather** → `/newbot` → paste the token, save.
2. Add the bot to your group and send `/patchpilot` there.
3. Reload Settings → click the group under "Chats seen" to fill its Chat ID → save → **Send test**.

Only outbound HTTPS to `api.telegram.org` is used (long polling). No webhook or port forwarding.

**Approvals never block.** When approval is needed, PatchPilot files a request, the job finishes as `deferred`,
and the queue keeps moving. When someone presses a button, the work starts as a new job:

| Button | Effect |
|---|---|
| ✅ Run now / Reboot now | start immediately |
| 🔁 Now, no reboots | (whole-batch scope) upgrade but skip reboots |
| 🌙 At next window | run at the group's next maintenance window, so approving at 7am doesn't reboot servers at 7am |
| ❌ Deny | nothing happens |

- **Scope** (Settings): *Reboots only* (default) upgrades straight away and asks before rebooting
  ("Can I reboot these?"); *Whole batch* changes nothing until approved. Router upgrades always ask for the whole
  batch, since every upgrade reboots.
- Requests wait as long as needed (expire after 7 days by default; 0 = never). A newer request for the same group
  replaces the older one.
- **Who may approve:** list Telegram user IDs; anyone else pressing a button is told their ID and ignored.
- The same buttons are on the **Approvals** page and job pages in the GUI.
- **Notifications:** batch results, server failures, a router lost after reboot, stage-1 / soak / health results,
  and a VPN tunnel going down or coming back. `/status` in the group returns a fleet summary.

**Telegram router upgrades:** Use `/upgradegroup` to select a MikroTik group, `/upgradegroup NAME` to select it directly, `/routergroups` to list groups, or `/upgrade [NAME]` for a single router. `/menu` includes both Linux and router group shortcuts. Confirmation is required; router upgrades use the existing sequential batch workflow, not staged rollout. RouterOS-current devices with enforced outdated RouterBOARD firmware display Firmware update required.

**Telegram update commands (Linux):** Send `/update` or `/updategroup` without arguments to open a clickable target list. Selecting a target opens the existing confirmation prompt; selection menus expire after five minutes and are restricted to their requester. `/servers` and `/groups` list targets; `/update NAME` and
`/updategroup NAME` request an update. Names are case-insensitive and may contain spaces; use `#ID`
for duplicate names. `/help` lists commands. Update commands require an explicit Telegram user ID
in the existing allowlist (blank disables these commands). Only the requester can confirm within five
minutes; confirmation is single-use and lost on restart. Updates use the existing maintenance queue,
group reboot/container policies and manual approval setting. Group commands run immediately after
confirmation rather than waiting for the maintenance window, unless existing approvals defer them.

> During upgrades, `needrestart` may restart services that use updated libraries even when reboots are held.

---

## 5. VPN tunnels (WireGuard, split tunnel)

*VPN tunnels → Add tunnel*: paste or load the `.conf` your VPN server gave you, **or** generate a keypair here and add the
shown public key as a peer on your server (a MikroTik WireGuard interface works fine).

- **Split tunnel only:** just the subnets you list in AllowedIPs (e.g. `10.20.0.0/16`) are routed into the tunnel.
  `0.0.0.0/0` is refused, and so is an endpoint inside the tunnelled subnets (that would loop).
- The tunnel lives **only inside the PatchPilot container**, so the Proxmox host's and LXC's routing is untouched.
  Ansible SSH, MikroTik REST/SSH and the route tester automatically use the tunnel for those subnets.
- `DNS=` from imported configs is ignored. Enroll remote hosts by IP, or by names your LAN DNS resolves.
- Autostart + a watchdog that reconnects within a minute.
- **Route tester** shows which interface (and tunnel) a target uses, and checks a TCP port.
- Uses the host kernel's WireGuard (`modprobe wireguard` on the Proxmox host). If that's unavailable, it falls back to
  the bundled `wireguard-go`; for that, pass `/dev/net/tun` into the LXC and uncomment `devices:` in `docker-compose.yml`:
  ```
  # /etc/pve/lxc/<id>.conf
  lxc.cgroup2.devices.allow: c 10:200 rwm
  lxc.mount.entry: /dev/net/tun dev/net/tun none bind,create=file
  ```

---

## 6. Groups & maintenance windows

*Groups & windows*: per group, choose weekdays + start time, reboot defaults, `upgrade` vs `dist-upgrade`, container
updates and halt-on-failure (Linux), or channel / firmware / backup (MikroTik). Windows can require Telegram approval
(Settings).

---

## 7. Removing a server

*Server → Remove*. Optionally tick **clean up the host** and give admin credentials once more. The `patchpilot`
account can't remove itself (by design), so PatchPilot deletes the account and its sudoers file using your login.

---

## Layout

```
app/main.py         web routes            app/linux.py      enroll / check / update (Ansible)
app/mikrotik.py     routers + rollouts     app/approvals.py  non-blocking approvals
app/telegram.py     bot + /status          app/vpn.py        WireGuard split tunnels
app/scheduler.py    windows, checks, ticks app/registry.py   container image digest checks
app/ansible/        check.yml, update.yml, reboot.yml, files/pp_agent.py (runs on targets, stdlib only)
```
Single process on purpose (one uvicorn worker): the job queues and scheduler live in it. Updates run strictly one
at a time; checks run in a separate lane.

### Docker cleanup

Settings > Docker cleanup defaults controls manual cleanup for all Docker-enabled hosts. Defaults: dangling images on; unused tagged images, stopped containers, networks, build cache and volumes off; age 168 hours. On a server detail page select Preview Docker cleanup, wait for the job, refresh the job page, review the candidates and confirm. Previews are single-use and expire in 15 minutes, including queue time. Routine updates no longer prune automatically. The agent rechecks reviewed candidates and does not force removal. Resources newly eligible after deletion require a new preview. Age means creation time, not time stopped; unknown timestamps are skipped. Only local networks and volumes are considered. Build cache is a policy-based preview using Docker disk inventory, not an exact deletion list; Docker builder prune applies its own age filter. Image removal may fail for multiply tagged images; no forced deletion is attempted. Logs show Docker disk usage before and after; shared layers mean image sizes are not reclaimed-space estimates. Volume and stopped container deletion can destroy data. No new host sudo permissions are required. Test on a noncritical host first.

### Additional Telegram commands

All additional commands require the configured chat and an explicit authorized user ID.
`/menu` provides read-only shortcuts; `/help` lists every command.
`/check NAME` and `/checkall` queue status refreshes (all includes routers).
`/info NAME`, `/pending`, `/security`, `/reboots`, `/health`, `/routers`,
`/containers`, and `/approvals` show cached information; refresh before relying on it.
`/jobs`, `/failed`, and `/history` show up to 20 jobs; `/history #JOB` shows a
specific job status. Per-server history is not indexed in the existing schema.
`/reboot NAME` requires a requester-only confirmation within five minutes;
this explicit reboot overrides group reboot policy and runs the existing autoremove
phase. It runs immediately in the maintenance queue after confirmation (no second
approval). `/cancel` discards only your unconfirmed requests, not running jobs.

## Portable settings recovery (Ubuntu host)

Install Python 3.9+ on the Ubuntu host. Finish all jobs and stop the app before using the recovery tool. It assumes the standard ./data bind mount. Run from the project directory as root. Backups include the database, credentials, SSH and encryption keys and known hosts. Runner artifacts are excluded; router backup archives are excluded unless requested with --include-router-backups. The archive is mode 0600, not encrypted. Copy it off the LXC using secure storage. Save your customized docker-compose.yml and .env separately, if present.

```sh
docker compose stop
python3 tools/recovery.py backup /root/patchpilot-settings-$(date +%Y%m%d-%H%M%S).tar.gz
docker compose up -d
```

On a fresh install, extract the application source, restore your customized Compose settings, and run before starting the application:

```sh
docker compose stop
python3 tools/recovery.py restore /root/patchpilot-settings-YYYYMMDD-HHMMSS.tar.gz
docker compose up -d --build
```

Restore validates the SQLite database and required keys before replacing data. Existing data is renamed to data-before-restore-* for manual rollback. Do not run two restored instances concurrently. Review scheduled jobs and pending approvals before resuming operations. LXC networking, Docker configuration and host settings are not included. Keep a separate Proxmox container backup.

## Application log retention
Settings > Application log retention defaults to 14 days (1-90 allowed). Cleanup runs on startup, after saving, and every 24 hours. Completed job output is cleared; job summaries, approvals and active jobs are retained. SQLite reuses freed pages and compacts when at least 4 MiB is reclaimable and sufficient temporary space exists. Increasing retention cannot recover cleared output. Docker stdout/stderr is separate; the supplied Compose file caps it at three 10 MB files. Merge the logging block into customized Compose files and recreate the container to apply it.

### Download archived router backups

Open Routers, select a router, and use Archived router backups to download either file from a complete backup set. Downloads require an authenticated session; incomplete backup sets are not displayed. Existing archives are discovered automatically. Store downloaded files securely.

### Group inventory and web upgrades
Linux servers and MikroTik routers are displayed in named group sections, including ungrouped devices. Use Check group or Upgrade group to operate on the entire displayed group, or select individual devices across groups and use the batch toolbar. Group buttons use the current toolbar reboot, halt and approval options where applicable. MikroTik groups also offer a staged rollout. Router drag ordering is within each group; the global order slots of other groups are preserved and the # column shows global rank.

### RouterOS approved versions
Set the global approved version on MikroTik Routers. Blank follows the configured channel latest. In Groups, set a MikroTik compliance override; on individual router details, set a router override. Router overrides take precedence over group overrides, then global. Clearing an override inherits the next level. Firmware enforcement is unchanged. Checks report newer releases without changing fixed compliance targets. Telegram sends one notice per global target/new release pair (persisted in SQLite), when enabled. Automatic installs are refused if the approved version is not offered by the configured channel; no downgrade or archived package upload is attempted. Staged rollouts require matching test and production pins per channel. Existing databases receive two nullable override columns automatically at startup.

### Operations and recovery update
The Operations & recovery page lists filesystem usage, device status, inventory CSV and centralized router backups. The settings export uses SQLite's online snapshot API and includes essential private keys; it is not encrypted. Restore offline with tools/recovery.py. Active jobs, pending approvals and active rollouts are not resumed from online exports. Storage threshold alerts run every 30 minutes (80/90 percent); optional daily Telegram report at 08:00 app timezone. Additional read-only Telegram commands: /health /compliance /offline /storage /versions /backups /failed /schedule /rebootrequired /dailyreport. Existing maintenance windows and periodic checks remain unchanged. Linux upgrades now require successful before/after status checks; router upgrades require final connectivity and compliance. Historical firmware repository, protocol-level health checks, scheduled independent router backups and web restore are not implemented in this release.

### Application time zone
Select Settings > Time zone to override the initial Docker TZ value (America/Chicago by default). The saved preference persists in the database. Maintenance windows and the 08:00 daily report use the selected IANA zone; changing it immediately rebuilds future schedules. Existing approved execution times and elapsed-duration timers remain unchanged. New job log lines include zone and UTC offset; historical log lines and UTC storage/export timestamps remain unchanged.

## REST repair and trusted IP access

### REST provisioning hardening

Choose manual (default), automatic self-signed, or PatchPilot-managed CA in
Settings > Router REST provisioning. Set a router-visible management source
CIDR or a per-destination management profile. Provision / repair REST accepts
Auto or REST devices on RouterOS v7, automatically tests HTTPS with TLS
verification, and saves secure inventory settings and trust only after a
successful probe. SSH-only inventory is not converted automatically. Existing
custom HTTPS ports and source restrictions are preserved; the configured port
must match the router's service port. Manual mode needs an assigned certificate
trusted by the OS or previously saved router trust.

Automatic modes recover the public certificate of an assigned PatchPilot
certificate or select a valid matching unassigned PatchPilot certificate
before issuance. Public certificates are exported over authenticated SSH/SFTP
without a private key, checked against the RouterOS SHA-256 fingerprint, and
validated for validity, SAN, server usage and selected issuer. The freshest
suitable unassigned certificate is selected. If an assigned certificate is
unsuitable for the selected mode, the operation stops rather than replacing
it. An administrator-owned certificate is preserved. Certificate mode changes
do not automatically replace existing assignments. New issuance is blocked if
an earlier import outcome is unresolved. Inspect the certificate store before
using the issuance-guard reset on router details. Existing
orphaned certificates are not automatically deleted: other router services may
reference them. Review certificate assignments before manually removing an
unused entry. Automatic renewal and exhaustive cross-service certificate
reference detection are not implemented.

Provisioning pins the SSH host key on first successful connection (TOFU).
Verify that fingerprint against the router on a trusted management path. Future
provisioning refuses a changed key; the pin reset is available
on router details after independently verifying a replacement device. Ordinary
SSH maintenance retains its existing host-key behavior. Use a trusted management
network. Direct REST connections no longer inherit HTTP proxy settings. The app
reads back service state, waits for HTTPS startup, retries transient connection
failures up to three times, and verifies rollback when service settings were
changed. No router firewall changes are made. The CA private key stays encrypted
in the data directory; back up the data directory and secret key together.

New router enrollment defaults to TLS verification. Select existing inventory
rows and click Enable secure REST settings to set HTTPS and verification without
changing credentials, monitoring transport, or router service state. The bulk
Provision / repair REST action is sequential. Routine automatic repair is opt-in;
repair is no longer performed as an upgrade step. Maintenance transport defaults
to SSH independently of monitoring. Test REST on one noncritical router first.

### Routing, network deployment, and segment isolation

Routing is a separate page immediately below VPN tunnels. It shows saved route
plans, interface addresses, the live kernel route tables (IPv4 and IPv6), policy
rules, forwarding state and a route/TCP tester. The namespace is explicit: bridge
mode shows the container's network; host mode shows the Linux host's network.

Save route plans in either format (one per line):

    # destination | next-hop gateway | interface | scope
    198.18.0.0/16 | 192.0.2.1 | eth1 | host
    198.51.100.0/24 | 203.0.113.1 | eth2 | host
    # optional source-first format: destination | REST source | interface | gateway | scope
    192.0.2.0/24 | 192.0.2.109/32 | eth1 | | host

The gateway is a next hop, not a router-visible REST source. Blank gateway means
directly connected. A source-free route uses the global REST source on MikroTik
routers. The most specific matching source profile overrides that fallback.
Existing router restrictions are preserved, not broadened automatically. Verify
which source the router actually sees (Docker NAT can change it).

Saved host route plans remain in the database. The Routing page generates host
commands and, in host-network mode, compares plans against live main-table
routes. The web container does not execute host route or firewall commands or
change host interface IPs. Use the displayed commands on the Linux host after
checking the NIC and next hop; make them persistent using the host's network
manager. Default routes are not accepted. Do not bridge management interfaces.

**Docker deployment options**

Keep bridge mode if using app-managed WireGuard tunnels. Bind the published web
port to the LAN IP by adding `PATCHPILOT_WEB_BIND=<actual eth0 IP>` to `.env`.
Optional container route writes require `PATCHPILOT_MANAGE_CONTAINER_ROUTES=1`,
container scope and a real container interface/gateway. They are disabled while
jobs are active. Recorded app-owned routes use protocol 242; only matching
recorded routes can be deleted. Existing routes are never replaced. Container
routes are restored at startup. Remove an old managed route before editing it.

Host networking is an opt-in alternative for multi-NIC hosts. Before switching,
move required app-managed WireGuard tunnels to host administration, back up
`data` and `.env`, and ensure that the host already has correct management IPs,
routes and firewall policies. Specify the actual LAN IP in `.env` (not a wildcard).
Run the standalone host Compose file, **not an overlay on the bridge file**:

    docker compose -f docker-compose.yml down
    docker compose -f docker-compose.host.yml up -d --build

Use `docker compose -f docker-compose.host.yml` for future rebuilds and upgrades
in host mode. It binds Uvicorn to the specified IP, drops NET_ADMIN, disables
app-managed VPN/route writes and the VPN watchdog. Host mode removes Docker's
management traffic NAT layer but does not guarantee a particular source address.
The host route table selects the outgoing interface and source. Verify using the
Routing route tester. To return to bridge mode, stop the host Compose deployment
and start `docker-compose.yml` again. Existing tunnel records are preserved.

**Firewall isolation:** on Routing, select the interfaces that must not forward
to one another (for example eth0, eth1, eth2). Save the plan and download its
nftables file. Review it, validate with `sudo nft -c -f patchpilot-isolation.nft`,
then apply with `sudo nft -f patchpilot-isolation.nft` on the host. It replaces
only the dedicated inet patchpilot_isolation table; it blocks both directions of
IPv4/IPv6 forwarding between selected interfaces without blocking locally
originated PatchPilot traffic. Integrate with the host's persistent firewall
manager. It does not change INPUT/OUTPUT, other firewall tables, routing sysctls
or switching inside a bridge. Protect the web listener with an INPUT firewall
and HTTPS if appropriate. Saving a plan does not install it. To remove it use
`sudo nft delete table inet patchpilot_isolation`.

### Administration and authentication

The Settings page groups access/security, general, automation, notifications,
and storage/logs. Global RouterOS settings (compliance, rollouts, maintenance
transport and REST certificates) are now on MikroTik routers. The Jobs page can
clear terminal history while preserving active jobs, approval-linked history
and records with outstanding cleanup previews. Ordinary confirmation dialogs
remain for destructive actions; no administrator password re-entry is required.

Trusted IP login bypass is disabled by default. A signed-in administrator can
configure it without re-entering a password. Matching clients receive operational
administrator access without a persistent login session. Changing the admin
password or the login policy itself requires a normal signed-in session, not
just IP-based access. Initial password setup remains required. Never allowlist
a reverse proxy, shared NAT gateway or Docker gateway. The client address is the
actual socket peer; Uvicorn proxy headers remain disabled. Use a dedicated
trusted network and restrict web access at the host firewall.

Upgrade: back up the existing data directory, replace application source files
with this release (preserving data and local Compose settings), and run
`docker compose up -d --build`. New settings default to disabled. If retaining a
custom Dockerfile, ensure Uvicorn uses `--no-proxy-headers`.

### Router maintenance transport
MikroTik routers > Maintenance transport defaults to SSH for router upgrades, firmware, reboot and maintenance verification, independent of inventory monitoring transport. Auto and REST are opt-in; backups use SSH for generation and SFTP for transfer. Auto only falls back at connection time, never replays an upgrade command.

## Restricted host network controller (optional, Linux systemd)

Existing bridge deployments are unchanged. For host mode, first identify the actual
LAN address/interface and management interfaces (`ip -br address`, `ip route`).
Use console access and back up host networking and PatchPilot data. Do not use an
interface carrying a default route as a management interface. Existing WireGuard
connections must be migrated separately to the host before switching modes.

On the host, from the extracted application directory:

```sh
sudo install -d -m 0755 /usr/local/lib/patchpilot
sudo install -m 0644 tools/host_network_agent.py /usr/local/lib/patchpilot/host_network_agent.py
sudo install -d -m 0700 /etc/patchpilot
sudoedit /etc/patchpilot/host-network.json
```

Example configuration (adjust names to the host; add more management NICs as needed):

```json
{"lan_interface":"eth0","management_interfaces":["eth1","eth2"]}
```

```sh
sudo chmod 600 /etc/patchpilot/host-network.json
sudo install -m 0644 tools/patchpilot-network.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now patchpilot-network
sudo systemctl status patchpilot-network
```

Set `PATCHPILOT_WEB_BIND` in `.env` to the actual LAN IPv4 address. Stop the old
bridge container and start the standalone host-mode deployment:

```sh
docker compose down
docker compose -f docker-compose.host.yml up -d --build
```

Use the same `-f docker-compose.host.yml` for subsequent upgrades. Do not merge
both Compose files. The app has no NET_ADMIN and uses a root-only Unix socket to
request restricted actions. The socket is mounted read-only, but permits RPC;
container compromise can therefore affect authorized management NICs. Do not
expose the web application to untrusted networks. The host firewall must restrict
access to the web listener; IP binding alone is not interface-based filtering.

Routing accepts `198.18.0.0/16 | 192.0.2.1 | eth1 | host` and
`198.51.100.0/24 | 203.0.113.1 | eth2 | host`. Gateways must be reachable on their
respective interfaces. Save the routes, then explicitly apply each with the admin
password. Existing routes are never replaced or adopted. Remove a managed route
before editing its next hop. The service restores recorded routes, IPv4 addresses
and per-management-interface IPv6 settings on startup. Its state is stored in
`/var/lib/patchpilot-network/state.json`; back this up separately. Inspect
`journalctl -u patchpilot-network` for restoration failures. Host network managers
may override changes; this has not been validated with every network manager.

The GUI adds/removes only controller-owned static IPv4 addresses and routes,
not existing addresses. It can disable IPv6 per authorized management interface.
Global IPv6 changes, link down/up, and firewall application remain host-admin
operations. Existing isolation plan generation is unchanged. Do not disable IPv6
on a host that relies on IPv6 without a separate connectivity review.

To return to bridge mode, stop the host-mode container, explicitly remove any
controller-owned configuration no longer desired, stop/disable the controller,
and start the original Compose configuration. Stopping the controller alone does
not remove applied kernel settings. Do not delete the state file before cleanup.

### First migration from the existing /opt/patchpilot installation
Download the replacement update.sh separately (the old updater ignores it).
Run from the host console as root: `bash /tmp/update.sh /tmp/patchpilot.zip --host`.
The updater prompts for the LAN IPv4 address on eth0 during initial migration, preserves the existing bind address in host mode, defaults to management eth1/eth2,
retains the original bridge Compose file, and installs the host controller.
It refuses migration if VPN records exist. Subsequent updates use
`/opt/patchpilot/update.sh /tmp/patchpilot.zip` and retain active host mode.
The updater retains the supplied ZIP. It does not change DHCP/default routes,
apply firewall rules, or disable IPv6 automatically. It checks controller access
and application health but cannot guarantee host capability in nested LXC.
If migration fails, inspect systemd and Compose logs; the backup is not restored
unless an administrator explicitly performs recovery with the application stopped.
Existing matching routes can be recorded without deleting the original external
route; if absent on restart the controller installs its own protocol-tagged route.


## Release 1.1.0 (2026-12-02)

- Existing host-mode deployments: run `./update.sh /tmp/patchpilot.zip`. The updater installs the new controller and itself, retaining local data and network configuration. `./update.sh --version`, the sidebar, `/healthz`, and Routing controller status identify the release. Future updater runs verify selected container source checksums and controller version.
- Routing: sign in with the administrator account (trusted-IP-only access is not sufficient for host changes), review the saved route plan and select **Save & Apply All Host Routes**. Successful routes are persisted by the controller in `/var/lib/patchpilot-network/state.json`. Individual errors and the live kernel route state appear separately. The controller initializes its state and reconciles recorded routes and IPv6 settings approximately every 30 seconds, including after reboot or delayed DHCP. Removing an entry from the plan does not delete an existing route. Use Stop managing / remove owned route to stop restoration; externally installed matching routes are adopted for restoration but are not deleted unless PatchPilot installed them. No default route or LAN route is changed automatically.
- Interfaces: check or uncheck Enable IPv6 for each authorized management interface and save. LAN is protected. Web and SSH access checkboxes configure inbound deny rules in the dedicated `inet patchpilot_access` nftables table, requiring `nft` on the host and appropriate kernel capabilities. They never override existing firewall denies, change the LAN listener or expose a new interface; these are restrictions, not an allowlist of new listeners. No policy is installed merely by upgrading. The host agent reports restoration errors.
- Web port: set `PATCHPILOT_WEB_PORT=8080` (or another unused port) in local `.env` and recreate using `docker compose -f docker-compose.host.yml up -d --force-recreate`. Use console access; a port change may require reapplying management-interface web-port deny policies. The existing bind IP is preserved. The default port is unchanged.
- The dashboard reports the controller version, managed route count, reconciliation errors and known REST leaf-certificate expiry warnings. Route/interface changes have a local audit trail. SSH remains the default maintenance transport.
- Not implemented in this build: native DHCP gateway acceptance controls, global IPv6 or protected LAN changes, automatic certificate renewal/deletion, full network transaction rollback, GUI web listener reconfiguration. These require deployment/backend or live RouterOS validation. Certificate issuance guards and reuse remain in place. No private deployment routes, host IPs, credentials or database are shipped.

## Release 1.1.1 (2026-12-02)

Network forms now honor the configured trusted-IP access policy while still requiring a valid session-bound CSRF token. Trusted-IP authorization is evaluated per request; no administrator login session is created. Authentication policy changes still require an explicit login.

## Release 1.1.2 (2026-12-02)

The protected LAN interface now supports the same persistent IPv6 checkbox as authorized management interfaces. Use IPv4 or console access when changing LAN IPv6; IPv6 sessions may disconnect. LAN IPv4 address, route and firewall protection remains unchanged. No IPv6 setting is changed by installing the release.

## Release 1.1.3 (2026-12-02)

- Read RouterOS HTTPS service properties with direct scalar queries and resolve internal certificate IDs with a reverse lookup.
- Log failing service properties without raw command output. Preserve existing source restrictions and stop on unresolved certificate references.


## Release 1.1.4 (2026-12-02)

- Existing installations: use the separately supplied v1.1.4 updater for this upgrade, even if the older updater is installed. For an already migrated host deployment run `bash /tmp/update.sh /tmp/patchpilot.zip --host`. Subsequent updates use the installed updater.
- Host networking is the default Compose file in this release. The updater makes it the default for migrated installations, even when the container has been removed. Existing bridge-only installations remain on their original Compose configuration unless explicitly migrated. `docker-compose.bridge.yml` is the legacy standalone option. Preserve local `.env`, data and host-controller state. Review custom Compose overrides before updating; the standard host Compose file is refreshed during migration.
- The updater installs and restarts the controller, recreates the app container and checks the socket, networking mode, component versions and selected source checksums. The controller runtime directory is retained across restarts. Active job errors include job IDs, titles and statuses.
- RouterOS service certificate IDs are resolved through a tagged inventory, direct scalar lookup, typed service reference or verified exact-service detail output. Unresolved references stop issuance. Normalized readback comparisons and bounded retries report expected and actual values on mismatch; rollback and certificate reuse remain mandatory. No automatic certificate deletion, DHCP default gateway changes or TLS verification bypass.
- Live RouterOS and Docker migration tests are still required. No deployment-specific IP addresses, routes, state files or credentials are included.


## Release 2.0.0 (2026-12-02)

### Upgrade from 1.1.4

Use the included replacement updater if there is any uncertainty about the installed updater version. Copy the full `patchpilot.zip` and the separate `update.sh` to `/tmp`, then run as root from `/opt/patchpilot`:

```sh
bash /tmp/update.sh /tmp/patchpilot.zip --host
```

After successful installation use `/opt/patchpilot/update.sh /tmp/patchpilot.zip` for normal updates. The updater keeps the local database, existing `.env`, approved host interfaces and managed host state. Host networking remains the default Compose configuration. Confirm the sidebar, installed updater and installed host controller all report `2.0.0`. No router certificate is removed, no default gateway is suppressed, no global IPv6 setting is selected, and no listener port is changed by an upgrade alone. Existing previously recorded policies continue to reconcile. Review any pending jobs before upgrading.

### REST certificate lifecycle

- Automatic modes can repair an unresolved typed certificate ID only when two explicit certificate-store checks agree that the store is empty and the service reference has not changed. If the store is inaccessible or nonempty, issuance is refused. The existing unresolved-import guard remains active. A rollback from a genuinely stale reference restores disabled HTTPS with no certificate because a deleted certificate cannot be restored.
- Select routers in the MikroTik inventory, then choose **Review REST certificates** for a job log of managed public certificate fingerprints, expiration dates and HTTPS assignment. A certificate not assigned to HTTPS may still be used by another RouterOS service, VPN, trust chain or script. The review is not a proof of safe deletion. Inspect all other uses on RouterOS before manually removing any obsolete certificate. No automatic certificate deletion is implemented.
- **Renew due certificates** reuses a suitable replacement if one already exists; otherwise it issues a replacement only for a verified PatchPilot-managed leaf due within 30 days (or expired), in self-signed or managed-CA mode. The previous certificate is retained, and the previous service configuration and local trust are restored if verification fails. Administrator-owned certificates are not replaced.
- Settings > RouterOS > REST provisioning offers opt-in scheduled renewal. The hourly scheduler selects previously verified, SSH-pinned devices with known expiration within 30 days and a minimum 24-hour interval between attempts. It does not run while other jobs are active. Leave this disabled until you have tested manual renewal. The public CA can be downloaded when initialized; private keys are never included.

### Networking

- Routing > Host interface management: per-interface IPv6 and inbound access controls remain available. The global IPv6 checkbox explicitly disables current interface flags (including loopback/virtual interfaces) and the future-interface default; clearing an active override restores the prior flag snapshot and recorded per-interface policies. Use the IPv4 web address and console access. This can disrupt IPv6-dependent services and VPNs. It does not change bootloader options. The host controller must have permission to write the kernel settings.
- Management interfaces may explicitly suppress DHCP-provided IPv4 defaults in the main table. This removes only simple DHCP defaults on the authorized management interface when a protected LAN default remains. Policies are stored and reconciled every 30 seconds, including after boot and DHCP renewals. Static defaults, policy routing tables and LAN defaults are not touched. Clearing suppression permits DHCP to install defaults on a later lease renewal; it does not invent a gateway. This is a controller-level fallback, not native DHCP-client configuration: defaults may briefly appear between reconciliations. For zero-transient operation configure the actual host network backend. In a uniquely matched systemd-networkd management profile, `[DHCPv4] UseGateway=no` suppresses the DHCP Router option, but classless static routes can still supply defaults. For NetworkManager, the management profile's `ipv4.never-default` setting is appropriate. Review the active backend and its configuration from a console before applying these changes. Do not modify the LAN's default route.
- The controller keeps `/var/lib/patchpilot-network/state.json` and the immediately preceding managed state at `/var/lib/patchpilot-network/state.previous.json`. These are local, sensitive configuration files. Route persistence failures, IPv6 persistence failures, and scoped DHCP/firewall changes have operation-specific rollback protections. They are not a full transaction or an automatic network lockout rollback timer. For recovery, use the console and review the current/previous state and updater backups; do not blindly copy old state over a running controller.
- Settings > Access & security > Web access & network deployment: stage a specific web port or clear the preference to return to the `.env` default. The current listener stays active until you restart the container. With no active jobs, run `docker compose restart patchpilot` from the console. The entrypoint preflights the requested address/port and synchronizes managed firewall ports; an unavailable request falls back to the deployment port. Health checks follow the active listener. To force the `.env` port, set `PATCHPILOT_WEB_USE_ENV=1` and recreate the container. The LAN bind address remains host-administered; the app never changes physical host IP addresses or the LAN default as part of a listener change.

### Inventory and dashboard

Select routers, open **Bulk edit selected router settings**, choose only the fields to change, review the confirmation, and apply. Monitoring transport, REST/SSH ports, secure HTTPS/TLS settings, group and test-router designation can be changed without touching credentials or live RouterOS services. Bulk settings are applied transactionally and refused while jobs are active. The global maintenance transport remains SSH by default. Dashboard fleet summaries link to inventories, device tables are collapsible, and the RouterOS table shows last active transport and known certificate renewal warnings.

### Validation and limitations

The included tests exercise stale certificate recovery, certificate reuse and renewal selection, DHCP suppression safeguards, IPv6 rollback, listener fallback, route rollback and bulk settings. Live RouterOS renewal, Linux network changes, Docker migration, and deployment-specific firewall behavior still require staged testing. Native persistent DHCP backend editing, automatic cross-service certificate deletion, and full transactional/lockout rollback remain deliberately unimplemented. Never run host-network changes remotely without a working recovery console. Release archives contain application source only, not local data, secrets, or deployment routes.

## Release 2.0.1

Detect the HTTPS source restriction property from service detail, prefer available-from on RouterOS 7.24 and later, and verify the restriction before enabling HTTPS. Existing certificates and rollback protections retained.


## Release 2.0.2

Generate both pre-upgrade backup files over the existing SSH/SFTP connection instead of REST, avoiding the RouterOS 60-second REST command limit. Allow 300 seconds of SSH channel inactivity for configuration export. The selected maintenance transport, backup verification, retention and halt-on-failure behavior are unchanged.
