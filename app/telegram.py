"""Telegram notifications, approval buttons and /status.

Long-polls the Bot API (outbound HTTPS only - no webhook / open port needed).
Approval logic lives in approvals.py; this module only talks to Telegram.
"""
import html
import secrets
import threading
import time

import httpx

from . import db, security

API = "https://api.telegram.org/bot{token}/{method}"
_seen_chats: dict = {}       # chat_id -> title, for the "Detect chat" helper
_poller_started = False
_update_requests = {}
_target_menus = {}


# ------------------------------------------------------------------ config
def cfg():
    tok = db.get_setting("tg_token")
    return {
        "token": security.decrypt(tok) if tok else "",
        "chat_id": db.get_setting("tg_chat_id", ""),
        "allowed": [x.strip() for x in str(db.get_setting("tg_allowed_users", "")).split(",") if x.strip()],
        "expire_days": int(db.get_setting("tg_expire_days", 7) or 0),
        "scope": db.get_setting("tg_scope", "reboots"),
        "approve_scheduled": bool(db.get_setting("tg_approve_scheduled", True)),
        "approve_manual": bool(db.get_setting("tg_approve_manual", False)),
        "notify": bool(db.get_setting("tg_notify", True)),
    }


def enabled():
    c = cfg()
    return bool(c["token"] and c["chat_id"])


def _call(method, token=None, **params):
    token = token or cfg()["token"]
    if not token:
        raise RuntimeError("Telegram bot token not set")
    timeout = params.get("timeout", 0) + 15
    try:
        r = httpx.post(API.format(token=token, method=method), json=params, timeout=timeout)
    except httpx.HTTPError as e:  # never let the token-bearing URL leak into logs
        raise RuntimeError(f"Telegram {method}: {e.__class__.__name__}") from None
    data = r.json()
    if not data.get("ok"):
        raise RuntimeError(f"Telegram {method}: {data.get('description')}")
    return data["result"]


def send(text, buttons=None, chat_id=None):
    c = cfg()
    params = {"chat_id": chat_id or c["chat_id"], "text": text, "parse_mode": "HTML",
              "disable_web_page_preview": True}
    if buttons:
        params["reply_markup"] = {"inline_keyboard": [buttons]}
    return _call("sendMessage", **params)


def notify(text):
    """Fire-and-forget notification (no-op if Telegram isn't configured)."""
    if not enabled() or not cfg()["notify"]:
        return
    try:
        send(text)
    except Exception as e:  # noqa: BLE001
        print(f"telegram notify failed: {e}")


def esc(s):
    return html.escape(str(s))


def edit(message_id, text):
    try:
        _call("editMessageText", chat_id=cfg()["chat_id"], message_id=message_id, parse_mode="HTML", text=text)
    except Exception:  # noqa: BLE001
        pass


# ------------------------------------------------------------------ polling loop
def _handle_callback(cq):
    c = cfg()
    user = cq.get("from", {})
    who = "@" + user["username"] if user.get("username") else user.get("first_name", "?")
    data = cq.get("data", "")
    reply = "Unknown action"
    if data.startswith("tu:"):
        reply = _confirm_update(cq, c)
    elif data.startswith("pick:"):
        reply = _pick_target(cq, c)
    elif data.startswith("menu:"):
        from . import telegram_extra
        chat = str(cq.get("message", {}).get("chat", {}).get("id"))
        uid = str(user.get("id"))
        command = data[5:]
        if chat == str(c["chat_id"]) and uid in c["allowed"] and command in telegram_extra.SHORTCUTS:
            if command in ("upgradegroup", "updategroup"):
                group = "router_group" if command == "upgradegroup" else True
                _show_targets(uid, chat, group, _targets(group))
            else:
                telegram_extra.dispatch(command, "", uid, chat, c)
            reply = "Done"
        else:
            reply = "Not authorized or unknown shortcut"
    elif data.startswith("ap:"):
        from . import approvals
        _, aid, decision = data.split(":", 2)
        if str(cq.get("message", {}).get("chat", {}).get("id")) != str(c["chat_id"]):
            reply = "Wrong chat"
        elif c["allowed"] and str(user.get("id")) not in c["allowed"]:
            reply = f"You're not allowed to approve (your id: {user.get('id')})"
        elif decision in ("now", "noreboot", "later", "deny"):
            reply = approvals.decide(int(aid), decision, who)
    try:
        _call("answerCallbackQuery", callback_query_id=cq["id"], text=reply)
    except Exception:  # noqa: BLE001
        pass


def _handle_message(msg):
    chat = msg.get("chat", {})
    _seen_chats[str(chat.get("id"))] = chat.get("title") or chat.get("username") or chat.get("first_name") or "?"
    parts = (msg.get("text") or "").strip().split(maxsplit=1)
    c = cfg()
    if not parts or str(chat.get("id")) != str(c["chat_id"]):
        return
    command = parts[0].split("@", 1)[0].lower()
    target = parts[1].strip() if len(parts) > 1 else ""
    from . import telegram_extra
    if telegram_extra.dispatch(command[1:] if command.startswith("/") else "", target, str(msg.get("from", {}).get("id")), str(chat["id"]), c):
        return
    if command in ("/health", "/compliance", "/offline", "/storage", "/versions", "/backups", "/failed", "/schedule", "/rebootrequired", "/dailyreport"):
        if str(msg.get("from", {}).get("id")) not in c["allowed"]:
            send("Not authorized.")
            return
        from . import operations
        _send_lines([esc(line) for line in operations.report(command[1:]).splitlines()])
        return
    if command in ("/status", "/patchpilot"):
        send(status_summary())
    elif command == "/help":
        send("/patchpilot - status\n/servers - Linux servers\n/groups - Linux groups\n"
             "/update [NAME] - select or update server\n/updategroup [NAME] - select or update Linux group\n/routergroups - list router groups\n/upgradegroup [NAME] - upgrade router group\n/upgrade [NAME] - upgrade router\n" + "\n".join(telegram_extra.HELP.values()))
    elif command in ("/servers", "/groups", "/update", "/updategroup", "/upgradegroup", "/upgrade", "/routergroups"):
        uid = str(msg.get("from", {}).get("id"))
        if uid not in c["allowed"]:
            send(f"Not authorized. Add your Telegram user ID ({esc(uid)}) in Settings.")
            return
        group = {"/upgradegroup": "router_group", "/routergroups": "router_group", "/upgrade": "router"}.get(command, command in ("/groups", "/updategroup"))
        rows = _targets(group)
        if command in ("/servers", "/groups", "/routergroups"):
            _send_lines([f"{r['id']}: {esc(r['name'])}" for r in rows] or ["No targets configured."])
            return
        if not target:
            _show_targets(uid, str(chat["id"]), group, rows)
            return
        matches = [r for r in rows if r["name"].casefold() == target.casefold()]
        if target.startswith("#") and target[1:].isdigit():
            matches = [r for r in rows if r["id"] == int(target[1:])]
        if len(matches) != 1:
            send("Specify one unique name or #ID. Use /groups, /servers, or /routergroups to list targets.")
            return
        row = matches[0]
        members = _members(group, row)
        if not members:
            send("No devices in this group.")
            return
        _request_update(uid, str(chat["id"]), group, row, members)


def _show_targets(uid, chat, group, rows):
    now = time.monotonic()
    for key, menu in list(_target_menus.items()):
        if menu[0] <= now or menu[1:3] == (uid, chat):
            del _target_menus[key]
    if not rows:
        send("No targets configured.")
        return
    token = secrets.token_urlsafe(12)
    _target_menus[token] = (now + 300, uid, chat, group, rows)
    for offset in range(0, len(rows), 30):
        buttons = [[{"text": f"{r['name']} (#{r['id']})"[:120],
                     "callback_data": f"pick:{token}:{r['id']}"}]
                   for r in rows[offset:offset + 30]]
        buttons.append([{"text": "Cancel", "callback_data": f"pick:{token}:cancel"}])
        _call("sendMessage", chat_id=chat,
              text=f"Select a {'router group' if group == 'router_group' else 'router' if group == 'router' else 'group' if group else 'server'} to update (expires in 5 minutes):",
              reply_markup={"inline_keyboard": buttons})


def _pick_target(cq, c):
    uid = str(cq.get("from", {}).get("id"))
    chat = str(cq.get("message", {}).get("chat", {}).get("id"))
    if chat != str(c["chat_id"]) or uid not in c["allowed"]:
        return "Not authorized"
    parts = cq.get("data", "").split(":")
    if len(parts) != 3:
        return "Unknown action"
    _, token, choice = parts
    menu = _target_menus.get(token)
    if not menu or menu[0] <= time.monotonic():
        return "Selection expired or already used"
    _, owner, origin, group, rows = menu
    if (uid, chat) != (owner, origin):
        return "Only the requester can select"
    if choice == "cancel":
        del _target_menus[token]
        return "Cancelled"
    row = next((r for r in rows if str(r["id"]) == choice), None)
    if row is None:
        return "Unknown target"
    del _target_menus[token]
    current = next((r for r in _targets(group) if r["id"] == row["id"]), None)
    if current != row:
        return "Target changed; request again"
    members = _members(group, current)
    if not members:
        send("No devices in this group.")
        return "Empty group"
    _request_update(uid, chat, group, current, members)
    return "Review the confirmation message"


def _request_update(uid, chat, group, row, members, action="update"):
    now = time.monotonic()
    for key, request in list(_update_requests.items()):
        if request[0] <= now:
            del _update_requests[key]
    token = secrets.token_urlsafe(12)
    preview = ", ".join(r["name"] for r in members)
    if len(esc(preview)) > 3000:
        send("Group too large for a confirmation preview; use the web UI.")
        return
    _update_requests[token] = (now + 300, uid, chat, group, row, members, action)
    detail = ("Explicit reboot overrides group reboot policy and may interrupt services; existing reboot workflow also runs autoremove. "
              if action == "reboot" else "Uses existing group policies and manual approval settings. May restart services or reboot. ")
    if group in ("router", "router_group"):
        detail = "Routers upgrade one at a time in configured order, using group backup/firmware policies and manual approval settings. May reboot; a lost router always halts the batch. "
    send(f"<b>Confirm {action}: {esc(row['name'])}</b>\n{esc(preview)}\n" + detail + "Expires in 5 minutes.",
         buttons=[{"text": "Confirm", "callback_data": f"tu:{token}:yes"},
                  {"text": "Cancel", "callback_data": f"tu:{token}:no"}])


def _send_lines(lines):
    chunk = ""
    for line in lines:
        if len(line) > 3500:
            continue
        if len(chunk) + len(line) > 3500:
            send(chunk)
            chunk = ""
        chunk += line + "\n"
    if chunk:
        send(chunk)


def _targets(group):
    if group == "router_group":
        return db.q("SELECT id,name,halt_on_failure FROM groups WHERE kind='mikrotik' ORDER BY name,id")
    if group == "router":
        return db.q("SELECT id,name FROM mikrotik_devices ORDER BY name,id")
    return db.q("SELECT id,name,halt_on_failure FROM groups WHERE kind='linux' ORDER BY name,id" if group else
                "SELECT id,name FROM linux_hosts ORDER BY name,id")


def _members(group, row):
    if group == "router_group":
        return db.q("SELECT id,name FROM mikrotik_devices WHERE group_id=? ORDER BY upgrade_order,name,id", (row["id"],))
    if group == "router":
        return [row]
    return db.q("SELECT id,name FROM linux_hosts WHERE group_id=? ORDER BY name,id", (row["id"],)) if group else [row]


def _confirm_update(cq, c):
    from . import jobs, linux
    parts = cq.get("data", "").split(":")
    if len(parts) != 3 or parts[2] not in ("yes", "no"):
        return "Unknown action"
    _, token, decision = parts
    uid = str(cq.get("from", {}).get("id"))
    chat = str(cq.get("message", {}).get("chat", {}).get("id"))
    if chat != str(c["chat_id"]) or uid not in c["allowed"]:
        return "Not authorized"
    request = _update_requests.get(token)
    if not request or request[0] <= time.monotonic():
        return "Request expired or already used"
    _, owner, origin, group, row, members, action = request
    if uid != owner or chat != origin:
        return "Only the requester can confirm"
    del _update_requests[token]
    if decision == "no":
        return "Cancelled"
    current = next((r for r in _targets(group) if r["id"] == row["id"]), None)
    if current != row or _members(group, current) != members:
        return "Targets changed; request again"
    if group in ("router", "router_group"):
        from . import mikrotik
        label = f"Telegram router upgrade: {row['name']}"
        jid = jobs.submit("maint-mikrotik", label, mikrotik.update_batch, [r["id"] for r in members],
                          bool(row.get("halt_on_failure", True)), c["approve_manual"], label,
                          group_id=row["id"] if group == "router_group" else None, lane="maint")
        send(f"Queued job #{jid}: {esc(label)}")
        return f"Queued job #{jid}"
    if action == "reboot":
        label = f"Telegram reboot: {row['name']}"
        jid = jobs.submit("maint-linux", label, linux.reboot_batch, [row["id"]], True, False, label, lane="maint")
        send(f"Queued job #{jid}: {esc(label)}")
        return f"Queued job #{jid}"
    label = f"Telegram update: {row['name']}"
    jid = jobs.submit("maint-linux", label, linux.update_batch, [r["id"] for r in members],
                      bool(row.get("halt_on_failure", True)), None, c["approve_manual"], label,
                      group_id=row["id"] if group else None, lane="maint")
    send(f"Queued job #{jid}: {esc(label)}")
    return f"Queued job #{jid}"


def status_summary():
    hosts = db.q("SELECT name, status, pending_count, security_count, reboot_required FROM linux_hosts ORDER BY name")
    routers = db.q("SELECT name, status, installed, latest FROM mikrotik_devices ORDER BY name")
    lines = ["📋 <b>PatchPilot status</b>"]
    if hosts:
        lines.append(f"\n<b>Servers</b> ({sum(1 for h in hosts if h['status'] == 'ok')}/{len(hosts)} up to date)")
        for h in hosts:
            icon = {"ok": "🟢", "pending": "🟡", "updating": "🔵"}.get(h["status"], "🔴")
            extra = f" {h['pending_count'] or 0} pkgs" + (f", {h['security_count']} sec" if h["security_count"] else "")
            lines.append(f"{icon} {esc(h['name'])}:{extra}{' ⟳reboot' if h['reboot_required'] else ''}")
    if routers:
        lines.append(f"\n<b>Routers</b> ({sum(1 for r in routers if r['status'] == 'compliant')}/{len(routers)} compliant)")
        for r in routers:
            icon = {"compliant": "🟢", "noncompliant": "🟡", "updating": "🔵"}.get(r["status"], "🔴")
            lines.append(f"{icon} {esc(r['name'])}: {esc(r['installed'] or '?')}"
                         + (f" → {esc(r['latest'])}" if r["latest"] and r["latest"] != r["installed"] else ""))
    pend = db.q("SELECT id, title FROM approvals WHERE status='pending'")
    if pend:
        lines.append("\n<b>Awaiting approval:</b> " + ", ".join(f"#{p['id']} {esc(p['title'])}" for p in pend))
    return "\n".join(lines)


def _poll_loop():
    offset = None
    while True:
        token = cfg()["token"]
        if not token:
            time.sleep(10)
            continue
        try:
            params = {"timeout": 40, "allowed_updates": ["message", "callback_query"]}
            if offset:
                params["offset"] = offset
            for upd in _call("getUpdates", token=token, **params):
                offset = upd["update_id"] + 1
                if "callback_query" in upd:
                    _handle_callback(upd["callback_query"])
                elif "message" in upd:
                    _handle_message(upd["message"])
        except Exception as e:  # noqa: BLE001
            print(f"telegram poll: {e}")
            time.sleep(15)


def start_poller():
    global _poller_started
    if not _poller_started:
        _poller_started = True
        threading.Thread(target=_poll_loop, daemon=True, name="telegram").start()


def seen_chats():
    return dict(_seen_chats)
