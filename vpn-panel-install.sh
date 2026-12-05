#!/usr/bin/env bash
# VPN Panel installer - run on the Vultr server as root:  bash vpn-panel-install.sh
set -euo pipefail
[ "$(id -u)" -eq 0 ] || { echo "Please run as root."; exit 1; }
[ -f /etc/wireguard/server.key ] || { echo "WireGuard server key not found in /etc/wireguard. Stop."; exit 1; }
WAN=$(ip route show default | awk '{print $5; exit}')
PUB4=$(ip -4 -o addr show dev "$WAN" scope global | awk '{print $4}' | cut -d/ -f1 | head -1)
echo "==> Network interface: $WAN   Public IPv4: $PUB4"

echo "==> Installing packages (Flask, qrencode)"
apt-get update -qq
DEBIAN_FRONTEND=noninteractive apt-get install -y -qq python3-flask qrencode wireguard-tools >/dev/null

mkdir -p /opt/vpn-panel /etc/vpn-panel /var/lib/vpn-panel
chmod 700 /etc/vpn-panel /var/lib/vpn-panel
[ -f /etc/wireguard/wg0.conf.before-panel ] || cp /etc/wireguard/wg0.conf /etc/wireguard/wg0.conf.before-panel

echo "==> Writing panel program"
cat > /opt/vpn-panel/app.py <<'PYEOF'
#!/usr/bin/env python3
"""
VPN Admin Panel - manages one WireGuard server (wg0) and gives every
client its own public IPv6 address from the server's /64.

Commands:
  app.py serve                 run the web panel (used by systemd)
  app.py init                  create the database
  app.py import-test           import the existing test profile (phone.key)
  app.py set-password [--random | PASSWORD]
  app.py add NAME              add a client from the command line (fallback)
  app.py apply                 rewrite wg0.conf and re-sync routes
"""
import ipaddress
import json
import os
import re
import secrets
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
from datetime import datetime, timezone
from functools import wraps

ENV_FILE = os.environ.get("VPN_PANEL_ENV", "/etc/vpn-panel/panel.env")
WG_DIR = os.environ.get("VPN_PANEL_WG_DIR", "/etc/wireguard")
VERSION = "1.0"


def load_env():
    cfg = {}
    with open(ENV_FILE) as f:
        for line in f:
            line = line.rstrip("\n")
            if line and not line.startswith("#") and "=" in line:
                k, v = line.split("=", 1)
                cfg[k.strip()] = v.strip()
    return cfg


CFG = load_env()
WG = CFG.get("WG_IFACE", "wg0")
WAN = CFG.get("WAN_IFACE", "enp1s0")
ENDPOINT = CFG.get("ENDPOINT", "")
WG_PORT = int(CFG.get("WG_PORT", "51820"))
V4_NET = ipaddress.ip_network(CFG.get("V4_NET", "10.66.0.0/24"))
ULA_NET = ipaddress.ip_network(CFG.get("ULA_NET", "fd66::/64"))
DNS = CFG.get("CLIENT_DNS", "1.1.1.1, 2606:4700:4700::1111")
DB_PATH = CFG.get("DB_PATH", "/var/lib/vpn-panel/panel.db")
PANEL_HOST = CFG.get("PANEL_HOST", "10.66.0.1")
PANEL_PORT = int(CFG.get("PANEL_PORT", "8088"))
SERVER_V4 = next(V4_NET.hosts())              # 10.66.0.1
SERVER_ULA = ULA_NET.network_address + 1       # fd66::1
NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 _.-]{0,39}$")
LOCK = threading.Lock()


# ---------------------------------------------------------------- helpers
def run(cmd, input_text=None):
    r = subprocess.run(cmd, input=input_text, capture_output=True, text=True)
    if r.returncode != 0:
        raise RuntimeError(f"{' '.join(cmd)} failed: {r.stderr.strip() or r.stdout.strip()}")
    return r.stdout


def db():
    con = sqlite3.connect(DB_PATH)
    con.row_factory = sqlite3.Row
    return con


def init_db():
    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
    with db() as con:
        con.execute("""
            CREATE TABLE IF NOT EXISTS clients (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT UNIQUE NOT NULL,
                private_key TEXT NOT NULL,
                public_key TEXT UNIQUE NOT NULL,
                ipv4 TEXT UNIQUE NOT NULL,
                ipv6 TEXT UNIQUE NOT NULL,
                public_v6 INTEGER NOT NULL DEFAULT 1,
                enabled INTEGER NOT NULL DEFAULT 1,
                created_at TEXT NOT NULL
            )""")


def server_private_key():
    with open(os.path.join(WG_DIR, "server.key")) as f:
        return f.read().strip()


def server_public_key():
    return run(["wg", "pubkey"], server_private_key() + "\n").strip()


def wan_addresses():
    """Return (public IPv4, server IPv6 address, IPv6 /64 network) of the WAN interface."""
    v4 = None
    v6 = None
    net6 = None
    for fam in ("-4", "-6"):
        data = json.loads(run(["ip", "-j", fam, "addr", "show", "dev", WAN, "scope", "global"]) or "[]")
        for link in data:
            for a in link.get("addr_info", []):
                ip = ipaddress.ip_address(a["local"])
                if ip.version == 4 and v4 is None:
                    v4 = str(ip)
                elif ip.version == 6 and v6 is None and not ip.is_private:
                    v6 = ip
                    net6 = ipaddress.ip_network(f"{ip}/64", strict=False)
    return v4, v6, net6


def gen_keypair():
    priv = run(["wg", "genkey"]).strip()
    pub = run(["wg", "pubkey"], priv + "\n").strip()
    return priv, pub


def all_clients(enabled_only=False):
    with db() as con:
        q = "SELECT * FROM clients"
        if enabled_only:
            q += " WHERE enabled=1"
        return con.execute(q + " ORDER BY id").fetchall()


def get_client(cid):
    with db() as con:
        return con.execute("SELECT * FROM clients WHERE id=?", (cid,)).fetchone()


def next_ipv4(used):
    for h in V4_NET.hosts():
        if h == SERVER_V4:
            continue
        if str(h) not in used:
            return h
    raise RuntimeError("No free tunnel IPv4 addresses left in " + str(V4_NET))


def new_public_ipv6(net6, server_v6, used):
    for _ in range(1000):
        cand = net6.network_address + secrets.randbits(64)
        if cand in (net6.network_address, server_v6) or str(cand) in used:
            continue
        return cand
    raise RuntimeError("Could not find a free IPv6 address")


def create_client(name, public_v6=True):
    name = name.strip()
    if not NAME_RE.match(name):
        raise ValueError("Name: 1-40 characters, letters, numbers, space, dot, dash or underscore.")
    rows = all_clients()
    if any(r["name"].lower() == name.lower() for r in rows):
        raise ValueError(f"A client called '{name}' already exists.")
    used4 = {r["ipv4"] for r in rows}
    used6 = {r["ipv6"] for r in rows}
    ip4 = next_ipv4(used4)
    if public_v6:
        _, server_v6, net6 = wan_addresses()
        if net6 is None:
            raise RuntimeError(f"No public IPv6 found on {WAN}; cannot assign a unique IPv6.")
        ip6 = new_public_ipv6(net6, server_v6, used6)
    else:
        ip6 = ULA_NET.network_address + int(ip4.packed[-1]) + 256 * int(ip4.packed[-2])
    priv, pub = gen_keypair()
    with db() as con:
        cur = con.execute(
            "INSERT INTO clients (name, private_key, public_key, ipv4, ipv6, public_v6, enabled, created_at) "
            "VALUES (?,?,?,?,?,?,1,?)",
            (name, priv, pub, str(ip4), str(ip6), 1 if public_v6 else 0,
             datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")))
        return cur.lastrowid


# ---------------------------------------------------------------- wireguard config
def server_conf_text():
    lines = [
        "# Managed by vpn-panel. Manual edits will be overwritten.",
        "[Interface]",
        f"Address = {SERVER_V4}/{V4_NET.prefixlen}, {SERVER_ULA}/{ULA_NET.prefixlen}",
        f"ListenPort = {WG_PORT}",
        f"PrivateKey = {server_private_key()}",
        f"PostUp = sysctl -q -w net.ipv6.conf.{WAN}.proxy_ndp=1; "
        f"iptables -t nat -A POSTROUTING -s {V4_NET} -o {WAN} -j MASQUERADE; "
        f"ip6tables -t nat -A POSTROUTING -s {ULA_NET} -o {WAN} -j MASQUERADE",
        f"PostDown = iptables -t nat -D POSTROUTING -s {V4_NET} -o {WAN} -j MASQUERADE; "
        f"ip6tables -t nat -D POSTROUTING -s {ULA_NET} -o {WAN} -j MASQUERADE",
        "",
    ]
    for c in all_clients(enabled_only=True):
        lines += [
            f"# {c['name']}",
            "[Peer]",
            f"PublicKey = {c['public_key']}",
            f"AllowedIPs = {c['ipv4']}/32, {c['ipv6']}/128",
            "",
        ]
    return "\n".join(lines)


def client_conf_text(c):
    return "\n".join([
        "[Interface]",
        f"PrivateKey = {c['private_key']}",
        f"Address = {c['ipv4']}/32, {c['ipv6']}/128",
        f"DNS = {DNS}",
        "MTU = 1420",
        "",
        "[Peer]",
        f"PublicKey = {server_public_key()}",
        f"Endpoint = {ENDPOINT}",
        "AllowedIPs = 0.0.0.0/0, ::/0",
        "PersistentKeepalive = 25",
        "",
    ])


def write_atomic(path, text, mode=0o600):
    d = os.path.dirname(path)
    fd, tmp = tempfile.mkstemp(dir=d)
    with os.fdopen(fd, "w") as f:
        f.write(text)
    os.chmod(tmp, mode)
    os.replace(tmp, path)


def apply():
    """Write wg0.conf, hot-reload peers, and sync IPv6 routes + NDP proxy entries."""
    conf_path = os.path.join(WG_DIR, f"{WG}.conf")
    write_atomic(conf_path, server_conf_text())
    stripped = run(["wg-quick", "strip", WG])
    fd, tmp = tempfile.mkstemp()
    try:
        with os.fdopen(fd, "w") as f:
            f.write(stripped)
        run(["wg", "syncconf", WG, tmp])
    finally:
        os.unlink(tmp)
    sync_ipv6()


def sync_ipv6():
    _, _, net6 = wan_addresses()
    if net6 is None:
        return
    wanted = {ipaddress.ip_address(c["ipv6"]) for c in all_clients(enabled_only=True)
              if c["public_v6"]}
    wanted = {a for a in wanted if a in net6}
    run(["sysctl", "-q", "-w", f"net.ipv6.conf.{WAN}.proxy_ndp=1"])

    # host routes for client addresses -> wg0
    routes = json.loads(run(["ip", "-j", "-6", "route", "show", "dev", WG]) or "[]")
    have_routes = set()
    for r in routes:
        dst = r.get("dst", "").split("/")[0]
        try:
            a = ipaddress.ip_address(dst)
        except ValueError:
            continue
        if a in net6:
            have_routes.add(a)
    for a in wanted - have_routes:
        run(["ip", "-6", "route", "replace", f"{a}/128", "dev", WG])
    for a in have_routes - wanted:
        run(["ip", "-6", "route", "del", f"{a}/128", "dev", WG])

    # proxy NDP so the provider's router can reach client addresses
    neighs = json.loads(run(["ip", "-j", "-6", "neigh", "show", "proxy", "dev", WAN]) or "[]")
    have_proxy = set()
    for n in neighs:
        try:
            a = ipaddress.ip_address(n.get("dst", ""))
        except ValueError:
            continue
        if a in net6:
            have_proxy.add(a)
    for a in wanted - have_proxy:
        run(["ip", "-6", "neigh", "replace", "proxy", str(a), "dev", WAN])
    for a in have_proxy - wanted:
        run(["ip", "-6", "neigh", "del", "proxy", str(a), "dev", WAN])


def wg_stats():
    """public_key -> dict(endpoint, handshake, rx, tx)"""
    stats = {}
    try:
        out = run(["wg", "show", WG, "dump"])
    except RuntimeError:
        return stats, False
    lines = out.strip().splitlines()
    for line in lines[1:]:
        p = line.split("\t")
        if len(p) >= 8:
            stats[p[0]] = {
                "endpoint": "" if p[2] == "(none)" else p[2],
                "handshake": int(p[4]),
                "rx": int(p[5]),
                "tx": int(p[6]),
            }
    return stats, True


def human_bytes(n):
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024 or unit == "TB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024


def ago(ts):
    if not ts:
        return "never"
    s = int(time.time()) - ts
    if s < 60:
        return f"{s}s ago"
    if s < 3600:
        return f"{s // 60}m ago"
    if s < 86400:
        return f"{s // 3600}h ago"
    return f"{s // 86400}d ago"


def set_password(pw):
    from werkzeug.security import generate_password_hash
    h = generate_password_hash(pw)
    with open(ENV_FILE) as f:
        lines = f.read().splitlines()
    out, done = [], False
    for line in lines:
        if line.startswith("ADMIN_HASH="):
            out.append("ADMIN_HASH=" + h)
            done = True
        else:
            out.append(line)
    if not done:
        out.append("ADMIN_HASH=" + h)
    write_atomic(ENV_FILE, "\n".join(out) + "\n")
    CFG["ADMIN_HASH"] = h


# ---------------------------------------------------------------- web app
def create_app():
    from flask import (Flask, Response, abort, flash, get_flashed_messages,
                       redirect, render_template_string, request, session, url_for)
    from markupsafe import Markup
    from werkzeug.security import check_password_hash

    app = Flask(__name__)
    app.secret_key = CFG["SECRET_KEY"]
    app.config.update(SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Strict",
                      PERMANENT_SESSION_LIFETIME=8 * 3600)

    def csrf_token():
        if "csrf" not in session:
            session["csrf"] = secrets.token_hex(16)
        return session["csrf"]

    app.jinja_env.globals["csrf_token"] = csrf_token
    app.jinja_env.filters["bytes"] = human_bytes
    app.jinja_env.filters["ago"] = ago

    @app.before_request
    def guard():
        if request.method == "POST" and request.form.get("csrf") != session.get("csrf"):
            abort(400)
        if request.endpoint not in ("login", "static") and not session.get("auth"):
            return redirect(url_for("login"))

    def page(title, body, **ctx):
        inner = render_template_string(body, **ctx)
        return render_template_string(LAYOUT, title=title, body=Markup(inner),
                                      auth=session.get("auth"),
                                      messages=get_flashed_messages(with_categories=True))

    @app.route("/login", methods=["GET", "POST"])
    def login():
        if request.method == "POST":
            h = load_env().get("ADMIN_HASH", "")
            if h and check_password_hash(h, request.form.get("password", "")):
                session.clear()
                session["auth"] = True
                session.permanent = True
                return redirect(url_for("index"))
            time.sleep(1.5)
            flash("Wrong password.", "err")
        return page("Login", LOGIN)

    @app.route("/logout", methods=["POST"])
    def logout():
        session.clear()
        return redirect(url_for("login"))

    @app.route("/")
    def index():
        stats, wg_up = wg_stats()
        try:
            v4, v6, net6 = wan_addresses()
        except Exception:
            v4, v6, net6 = None, None, None
        now = int(time.time())
        rows = []
        tot_rx = tot_tx = online = 0
        for c in all_clients():
            s = stats.get(c["public_key"], {})
            hs = s.get("handshake", 0)
            is_on = bool(c["enabled"] and hs and now - hs < 180)
            online += is_on
            tot_rx += s.get("rx", 0)
            tot_tx += s.get("tx", 0)
            rows.append({"c": c, "s": s, "online": is_on})
        return page("Dashboard", DASHBOARD, rows=rows, wg_up=wg_up, v4=v4, v6=v6, net6=net6,
                    online=online, tot_rx=tot_rx, tot_tx=tot_tx, endpoint=ENDPOINT)

    @app.route("/clients/add", methods=["POST"])
    def add():
        try:
            with LOCK:
                cid = create_client(request.form.get("name", ""),
                                    request.form.get("public_v6") == "1")
                apply()
            flash("Client created. Download its profile below.", "ok")
            return redirect(url_for("client", cid=cid))
        except Exception as e:
            flash(str(e), "err")
            return redirect(url_for("index"))

    @app.route("/clients/<int:cid>")
    def client(cid):
        c = get_client(cid) or abort(404)
        stats, _ = wg_stats()
        s = stats.get(c["public_key"], {})
        v4, _, _ = wan_addresses()
        return page(c["name"], CLIENT, c=c, s=s, v4=v4, conf=client_conf_text(c))

    @app.route("/clients/<int:cid>/download")
    def download(cid):
        c = get_client(cid) or abort(404)
        fname = re.sub(r"[^A-Za-z0-9_.-]", "-", c["name"]) + ".conf"
        return Response(client_conf_text(c), mimetype="application/octet-stream",
                        headers={"Content-Disposition": f'attachment; filename="{fname}"'})

    @app.route("/clients/<int:cid>/qr.svg")
    def qr(cid):
        c = get_client(cid) or abort(404)
        svg = run(["qrencode", "-t", "SVG", "-m", "2", "-o", "-"], client_conf_text(c))
        return Response(svg, mimetype="image/svg+xml", headers={"Cache-Control": "no-store"})

    @app.route("/clients/<int:cid>/toggle", methods=["POST"])
    def toggle(cid):
        c = get_client(cid) or abort(404)
        with LOCK:
            with db() as con:
                con.execute("UPDATE clients SET enabled=? WHERE id=?", (0 if c["enabled"] else 1, cid))
            apply()
        flash(f"{c['name']} {'disabled' if c['enabled'] else 'enabled'}.", "ok")
        return redirect(request.referrer or url_for("index"))

    @app.route("/clients/<int:cid>/delete", methods=["POST"])
    def delete(cid):
        c = get_client(cid) or abort(404)
        with LOCK:
            with db() as con:
                con.execute("DELETE FROM clients WHERE id=?", (cid,))
            apply()
        flash(f"{c['name']} deleted.", "ok")
        return redirect(url_for("index"))

    @app.route("/settings", methods=["GET", "POST"])
    def settings():
        if request.method == "POST":
            p1, p2 = request.form.get("p1", ""), request.form.get("p2", "")
            if len(p1) < 10:
                flash("Use at least 10 characters.", "err")
            elif p1 != p2:
                flash("Passwords do not match.", "err")
            else:
                set_password(p1)
                flash("Password changed.", "ok")
                return redirect(url_for("index"))
        return page("Settings", SETTINGS)

    return app


# ---------------------------------------------------------------- templates
LAYOUT = """<!doctype html><html><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{{ title }} · VPN Panel</title>
<style>
:root{--bg:#f5f6f8;--card:#fff;--ink:#1d2330;--mut:#6b7385;--line:#e3e6ec;--acc:#2f5bea;--ok:#1a8a4a;--bad:#c0392b}
@media (prefers-color-scheme:dark){:root{--bg:#12151b;--card:#1b2029;--ink:#e8ebf1;--mut:#9aa3b5;--line:#2a313d;--acc:#6d8cff;--ok:#43c27a;--bad:#ff6b5e}}
*{box-sizing:border-box}body{margin:0;font:15px/1.45 -apple-system,system-ui,Segoe UI,Roboto,sans-serif;background:var(--bg);color:var(--ink)}
header{display:flex;align-items:center;justify-content:space-between;padding:14px 16px;border-bottom:1px solid var(--line);background:var(--card)}
header b{font-size:17px}header nav a,header nav button{margin-left:12px;color:var(--acc);text-decoration:none;background:none;border:0;font:inherit;cursor:pointer}
main{max-width:860px;margin:0 auto;padding:16px}
.card{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:14px 16px;margin-bottom:14px}
h2{font-size:16px;margin:0 0 10px}.mut{color:var(--mut)}.small{font-size:13px}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:10px}
.stat b{display:block;font-size:18px}.stat span{color:var(--mut);font-size:12px}
code,.mono{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:13px;word-break:break-all}
.row{display:flex;flex-wrap:wrap;gap:8px;align-items:center}
input[type=text],input[type=password]{flex:1;min-width:0;padding:10px 12px;border:1px solid var(--line);border-radius:8px;background:var(--bg);color:var(--ink);font:inherit}
.btn{display:inline-block;padding:9px 14px;border-radius:8px;border:1px solid var(--line);background:var(--card);color:var(--ink);text-decoration:none;font:inherit;cursor:pointer}
.btn.pri{background:var(--acc);border-color:var(--acc);color:#fff}.btn.danger{color:var(--bad)}
.pill{display:inline-block;padding:2px 8px;border-radius:99px;font-size:12px;border:1px solid var(--line)}
.on{color:var(--ok);border-color:var(--ok)}.off{color:var(--mut)}.dis{color:var(--bad);border-color:var(--bad)}
.client{border-top:1px solid var(--line);padding:12px 0}.client:first-of-type{border-top:0}
.client a.name{font-weight:600;color:var(--ink);text-decoration:none;font-size:16px}
dl{display:grid;grid-template-columns:auto 1fr;gap:6px 12px;margin:0}dt{color:var(--mut)}dd{margin:0}
.msg{padding:10px 14px;border-radius:8px;margin-bottom:12px}.msg.ok{background:#1a8a4a22;color:var(--ok)}.msg.err{background:#c0392b22;color:var(--bad)}
.qr{background:#fff;padding:8px;border-radius:8px;max-width:280px}.qr img{width:100%;display:block}
form.inline{display:inline}
</style></head><body>
<header><b>VPN Panel</b>{% if auth %}<nav><a href="/">Clients</a><a href="/settings">Settings</a>
<form class="inline" method="post" action="/logout"><input type="hidden" name="csrf" value="{{ csrf_token() }}"><button>Log out</button></form></nav>{% endif %}</header>
<main>{% for cat, m in messages %}<div class="msg {{ cat }}">{{ m }}</div>{% endfor %}{{ body }}</main></body></html>"""

LOGIN = """<div class="card" style="max-width:380px;margin:40px auto">
<h2>Sign in</h2><form method="post" class="row">
<input type="hidden" name="csrf" value="{{ csrf_token() }}">
<input type="password" name="password" placeholder="Admin password" autofocus required>
<button class="btn pri">Sign in</button></form></div>"""

DASHBOARD = """
<div class="card"><h2>Server</h2><div class="grid">
<div class="stat"><b>{{ 'Running' if wg_up else 'DOWN' }}</b><span>WireGuard</span></div>
<div class="stat"><b>{{ online }} / {{ rows|length }}</b><span>Online / clients</span></div>
<div class="stat"><b>{{ tot_tx|bytes }}</b><span>Sent to clients</span></div>
<div class="stat"><b>{{ tot_rx|bytes }}</b><span>Received from clients</span></div>
</div>
<dl style="margin-top:12px" class="small">
<dt>Shared IPv4</dt><dd class="mono">{{ v4 or '?' }}</dd>
<dt>IPv6 block</dt><dd class="mono">{{ net6 or 'none found' }}</dd>
<dt>Endpoint</dt><dd class="mono">{{ endpoint }}</dd></dl></div>

<div class="card"><h2>Add client</h2>
<form method="post" action="/clients/add">
<input type="hidden" name="csrf" value="{{ csrf_token() }}">
<div class="row"><input type="text" name="name" placeholder="e.g. majid-iphone" maxlength="40" required>
<button class="btn pri">Add</button></div>
<label class="small mut" style="display:block;margin-top:8px">
<input type="checkbox" name="public_v6" value="1" checked> Give this client its own public IPv6</label>
</form></div>

<div class="card"><h2>Clients</h2>
{% if not rows %}<p class="mut">No clients yet.</p>{% endif %}
{% for r in rows %}{% set c = r.c %}
<div class="client">
<div class="row" style="justify-content:space-between">
<a class="name" href="/clients/{{ c.id }}">{{ c.name }}</a>
{% if not c.enabled %}<span class="pill dis">disabled</span>
{% elif r.online %}<span class="pill on">online</span>{% else %}<span class="pill off">offline</span>{% endif %}
</div>
<dl class="small" style="margin-top:6px">
<dt>IPv6</dt><dd class="mono">{{ c.ipv6 }} {% if c.public_v6 %}<span class="pill on">unique</span>{% else %}<span class="pill off">shared</span>{% endif %}</dd>
<dt>IPv4</dt><dd class="mono">{{ v4 or '?' }} <span class="pill off">shared</span> · tunnel {{ c.ipv4 }}</dd>
<dt>Last seen</dt><dd>{{ (r.s.handshake or 0)|ago }}{% if r.s.endpoint %} · from <span class="mono">{{ r.s.endpoint }}</span>{% endif %}</dd>
<dt>Data</dt><dd>↓ {{ (r.s.tx or 0)|bytes }} · ↑ {{ (r.s.rx or 0)|bytes }}</dd>
</dl>
<div class="row" style="margin-top:8px">
<a class="btn" href="/clients/{{ c.id }}/download">Download</a>
<a class="btn" href="/clients/{{ c.id }}">QR / details</a>
<form class="inline" method="post" action="/clients/{{ c.id }}/toggle"><input type="hidden" name="csrf" value="{{ csrf_token() }}">
<button class="btn">{{ 'Disable' if c.enabled else 'Enable' }}</button></form>
<form class="inline" method="post" action="/clients/{{ c.id }}/delete" onsubmit="return confirm('Delete {{ c.name }}? Its profile will stop working.')">
<input type="hidden" name="csrf" value="{{ csrf_token() }}"><button class="btn danger">Delete</button></form>
</div></div>{% endfor %}</div>"""

CLIENT = """
<p><a href="/" class="small">← All clients</a></p>
<div class="card"><h2>{{ c.name }}
{% if not c.enabled %}<span class="pill dis">disabled</span>{% endif %}</h2>
<dl>
<dt>Websites see (IPv6)</dt><dd class="mono">{{ c.ipv6 }} {% if c.public_v6 %}<span class="pill on">unique to this client</span>{% else %}<span class="pill off">shared</span>{% endif %}</dd>
<dt>Websites see (IPv4)</dt><dd class="mono">{{ v4 or '?' }} <span class="pill off">shared</span></dd>
<dt>Tunnel IPv4</dt><dd class="mono">{{ c.ipv4 }}</dd>
<dt>Public key</dt><dd class="mono">{{ c.public_key }}</dd>
<dt>Created</dt><dd>{{ c.created_at }}</dd>
<dt>Last seen</dt><dd>{{ (s.handshake or 0)|ago }}</dd>
<dt>Connected from</dt><dd class="mono">{{ s.endpoint or '-' }}</dd>
<dt>Data</dt><dd>↓ {{ (s.tx or 0)|bytes }} · ↑ {{ (s.rx or 0)|bytes }}</dd>
</dl>
<div class="row" style="margin-top:12px">
<a class="btn pri" href="/clients/{{ c.id }}/download">Download .conf</a>
<form class="inline" method="post" action="/clients/{{ c.id }}/toggle"><input type="hidden" name="csrf" value="{{ csrf_token() }}">
<button class="btn">{{ 'Disable' if c.enabled else 'Enable' }}</button></form>
<form class="inline" method="post" action="/clients/{{ c.id }}/delete" onsubmit="return confirm('Delete {{ c.name }}?')">
<input type="hidden" name="csrf" value="{{ csrf_token() }}"><button class="btn danger">Delete</button></form>
</div></div>
<div class="card"><h2>QR code</h2><p class="small mut">Scan with the WireGuard app on another device.</p>
<div class="qr"><img src="/clients/{{ c.id }}/qr.svg" alt="QR code"></div></div>
<div class="card"><details><summary>Show config text (contains private key)</summary>
<pre class="mono" style="white-space:pre-wrap">{{ conf }}</pre></details></div>"""

SETTINGS = """<div class="card" style="max-width:420px"><h2>Change admin password</h2>
<form method="post"><input type="hidden" name="csrf" value="{{ csrf_token() }}">
<div class="row" style="margin-bottom:8px"><input type="password" name="p1" placeholder="New password (10+ characters)" required></div>
<div class="row" style="margin-bottom:8px"><input type="password" name="p2" placeholder="Repeat new password" required></div>
<button class="btn pri">Save</button></form></div>"""


# ---------------------------------------------------------------- CLI
def import_test():
    if all_clients():
        print("Clients already exist; nothing imported.")
        return
    key_path = os.path.join(WG_DIR, "phone.key")
    conf_path = os.path.join(WG_DIR, "phone.conf")
    if not (os.path.exists(key_path) and os.path.exists(conf_path)):
        print("No test profile found; nothing imported.")
        return
    priv = open(key_path).read().strip()
    pub = run(["wg", "pubkey"], priv + "\n").strip()
    addr = re.search(r"^Address\s*=\s*(.+)$", open(conf_path).read(), re.M).group(1)
    ip4 = ip6 = None
    for part in addr.split(","):
        iface = ipaddress.ip_interface(part.strip())
        if iface.version == 4:
            ip4 = str(iface.ip)
        else:
            ip6 = str(iface.ip)
    with db() as con:
        con.execute(
            "INSERT INTO clients (name, private_key, public_key, ipv4, ipv6, public_v6, enabled, created_at) "
            "VALUES (?,?,?,?,?,0,1,?)",
            ("vultr-test", priv, pub, ip4, ip6, datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")))
    print("Imported existing test profile as 'vultr-test'.")


def main(argv):
    cmd = argv[1] if len(argv) > 1 else "serve"
    if cmd == "init":
        init_db()
    elif cmd == "import-test":
        init_db()
        import_test()
    elif cmd == "set-password":
        if len(argv) > 2 and argv[2] != "--random":
            pw = argv[2]
        else:
            pw = secrets.token_urlsafe(12)
        set_password(pw)
        print(pw)
    elif cmd == "add":
        init_db()
        with LOCK:
            cid = create_client(" ".join(argv[2:]) or "client", True)
            apply()
        print(client_conf_text(get_client(cid)))
    elif cmd == "apply":
        apply()
        print("Applied.")
    elif cmd == "serve":
        init_db()
        try:
            apply()
        except Exception as e:  # keep the panel reachable even if sync has an issue
            print("apply at startup failed:", e, file=sys.stderr)
        create_app().run(host=PANEL_HOST, port=PANEL_PORT, threaded=True)
    else:
        print(__doc__)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
PYEOF
chmod 700 /opt/vpn-panel/app.py

if [ ! -f /etc/vpn-panel/panel.env ]; then
  umask 077
  cat > /etc/vpn-panel/panel.env <<EOF
SECRET_KEY=$(python3 -c 'import secrets;print(secrets.token_hex(32))')
WG_IFACE=wg0
WAN_IFACE=$WAN
ENDPOINT=$PUB4:51820
WG_PORT=51820
V4_NET=10.66.0.0/24
ULA_NET=fd66::/64
CLIENT_DNS=1.1.1.1, 2606:4700:4700::1111
PANEL_HOST=10.66.0.1
PANEL_PORT=8088
DB_PATH=/var/lib/vpn-panel/panel.db
ADMIN_HASH=
EOF
fi

echo "==> Enabling IPv6 neighbour proxy (lets each client use its own IPv6)"
printf 'net.ipv6.conf.%s.proxy_ndp=1\nnet.ipv6.conf.%s.accept_ra=2\nnet.ipv4.ip_forward=1\nnet.ipv6.conf.all.forwarding=1\n' "$WAN" "$WAN" > /etc/sysctl.d/98-vpn-panel.conf
sysctl -q -p /etc/sysctl.d/98-vpn-panel.conf

python3 /opt/vpn-panel/app.py import-test

echo "==> Firewall: panel reachable only through the VPN"
ufw allow in on wg0 to 10.66.0.1 port 8088 proto tcp >/dev/null

cat > /etc/systemd/system/vpn-panel.service <<'EOF'
[Unit]
Description=VPN admin panel
After=wg-quick@wg0.service network-online.target
Requires=wg-quick@wg0.service

[Service]
ExecStart=/usr/bin/python3 /opt/vpn-panel/app.py serve
Restart=on-failure
RestartSec=3

[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload

PW=""
if grep -q '^ADMIN_HASH=$' /etc/vpn-panel/panel.env; then
  PW=$(python3 /opt/vpn-panel/app.py set-password --random)
fi
systemctl enable vpn-panel >/dev/null 2>&1
systemctl restart vpn-panel
sleep 2
systemctl is-active --quiet vpn-panel && echo "==> Panel is running" || { echo "Panel failed to start:"; journalctl -u vpn-panel -n 20 --no-pager; exit 1; }

echo
echo "================================================================"
echo " VPN Panel installed"
echo " 1. Connect your phone to the Vultr VPN profile"
echo " 2. Open in Safari:  http://10.66.0.1:8088"
if [ -n "$PW" ]; then
echo " 3. Admin password:  $PW"
echo "    (save it now - change it later under Settings)"
else
echo " 3. Use your existing admin password"
fi
echo "================================================================"
