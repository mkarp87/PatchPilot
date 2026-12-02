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

- **Router backups:** enable or disable per group under Groups. Enabled backups require SSH/SFTP access even for REST-managed routers. Files are generated and downloaded one at a time, verified by size, and removed from the router before the firmware download. The last two complete pairs per router ID are stored in `./data/router-backups/<router-id>/` (container `/data/router-backups/`). Backup files are sensitive and stored unencrypted with restricted local permissions; protect the data volume. Transfer or cleanup failures stop that router's upgrade; incomplete server archives and any untransferred router files are retained for investigation. Existing router files are not automatically deleted.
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

In Settings > Router REST provisioning, enable optional automatic repair and
specify the PatchPilot management source CIDR(s), with a retry cooldown.
Use Diagnose REST or Provision / repair REST on individual or selected existing
routers. Auto transport, RouterOS v7, HTTPS, TLS verification and a matching
service port are required. Choose manual (default), automatic self-signed, or
PatchPilot-managed CA. Automatic modes generate a local RSA server certificate
with an IP or DNS SAN, upload it via SSH/SFTP as encrypted PKCS12, import it,
and assign it only if no certificate is already assigned. Trust is stored per
router after a successful verified REST probe. The CA key is encrypted using
the existing PatchPilot secret key; back up the data directory. Existing SSH
transport accepts unknown host keys: use a trusted management network and
verify the router identity independently before provisioning. Existing service
address restrictions are preserved; if absent, explicit source CIDRs are
required. A failed verification attempts to restore service settings and local
trust; imported certificate entries may remain for inspection. No firewall
changes, automatic certificate renewal or RouterOS v6 conversion are performed.
Certificates are valid for one year; renew manually before expiry. SSH remains
available. Test on a noncritical router first.

Settings > Trusted IP login bypass is disabled by default. Set exact IPs or
CIDRs and enter the current admin password to enable it. Matching clients receive
full admin access on each request, without a persistent authenticated session.
Initial password setup is still required. The displayed client address is the
actual socket peer. Forwarded headers are disabled in the Docker image; keep
that setting for IP bypass. Never allowlist a reverse proxy, shared NAT or Docker
gateway, since all clients sharing that address would receive administrator
access. For reverse-proxied deployments leave bypass disabled unless the actual
peer is a dedicated trusted client. Use HTTPS and restrict access at the network
boundary; IP trust is not a substitute for individual authentication.

Upgrade: back up the existing data directory, replace application source files
with this release (preserving data and local Compose settings), and run
`docker compose up -d --build`. New settings default to disabled. If retaining a
custom Dockerfile, ensure Uvicorn uses `--no-proxy-headers`.
