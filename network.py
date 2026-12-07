import json
import os
import time
import socket
import threading
from datetime import datetime
from collections import deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

# ==========================================
# ANDROID NETWORK SHIELD
# Local dashboard + DNS filtering + access log
# Standard Python libraries only
# ==========================================

APP_NAME = "ANDROID NETWORK SHIELD"
HOST = "127.0.0.1"
PORT = 8765

# --- Config ---
REFRESH_INTERVAL = 5      # network monitor loop
WATCH_INTERVAL = 60       # NEW: seconds between background watchlist cycles
TIMEOUT = 4
RESET_ON_START = True     # wipe all data on startup; set False after first run

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
BLOCK_FILE = os.path.join(BASE_DIR, "shield_blocklist.json")
EVENT_FILE = os.path.join(BASE_DIR, "shield_domains.json")
HISTORY_FILE = os.path.join(BASE_DIR, "shield_history.json")
ACCESS_FILE = os.path.join(BASE_DIR, "shield_access_log.json")
WATCH_FILE = os.path.join(BASE_DIR, "shield_watchlist.json")   # NEW
HOSTS_OUT = os.path.join(BASE_DIR, "shield_hosts.txt")

lock = threading.RLock()
running = True
watch_event = threading.Event()   # NEW: wakes watch worker when list changes

blocklist = set()
watchlist = set()                 # NEW
domain_events = deque(maxlen=100)
history = deque(maxlen=50)
access_log = {}

status = {
    "connected": False,
    "latency": None,
    "local_ip": "Unknown",
    "dns": "Checking...",
    "last_check": "Not checked"
}


# ==========================================
# STORAGE
# ==========================================

def load_json(path, default):
    try:
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)
    except (OSError, json.JSONDecodeError):
        return default


def save_json(path, data):
    temporary = path + ".tmp"
    with open(temporary, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)
    os.replace(temporary, path)


def load_data():
    global blocklist, access_log, watchlist

    raw = load_json(BLOCK_FILE, [])
    if isinstance(raw, list):
        blocklist = {
            value for item in raw
            if isinstance(item, str) and (value := normalize_domain(item))
        }

    events = load_json(EVENT_FILE, [])
    logs = load_json(HISTORY_FILE, [])
    access = load_json(ACCESS_FILE, {})
    watch = load_json(WATCH_FILE, [])           # NEW

    if isinstance(events, list):
        domain_events.extend(events[-100:])
    if isinstance(logs, list):
        history.extend(logs[-50:])
    if isinstance(access, dict):
        access_log = {
            k: v for k, v in access.items()
            if isinstance(v, dict) and "count" in v and normalize_domain(k)
        }
    if isinstance(watch, list):                 # NEW
        watchlist = {
            value for item in watch
            if isinstance(item, str) and (value := normalize_domain(item))
        }


def reset_all_data():
    global blocklist, access_log, watchlist
    with lock:
        blocklist.clear()
        watchlist.clear()
        domain_events.clear()
        history.clear()
        access_log = {}
    for path in (BLOCK_FILE, EVENT_FILE, HISTORY_FILE, ACCESS_FILE, WATCH_FILE, HOSTS_OUT):
        try:
            os.remove(path)
        except OSError:
            pass


def persist_blocklist():
    with lock:
        save_json(BLOCK_FILE, sorted(blocklist))


def persist_watchlist():                        # NEW
    with lock:
        save_json(WATCH_FILE, sorted(watchlist))


def persist_events():
    with lock:
        save_json(EVENT_FILE, list(domain_events))


def persist_history():
    with lock:
        save_json(HISTORY_FILE, list(history))


def persist_access_log():
    with lock:
        if len(access_log) > 3000:
            keep = dict(sorted(
                access_log.items(),
                key=lambda kv: kv[1].get("last_seen", ""),
                reverse=True
            )[:3000])
            access_log.clear()
            access_log.update(keep)
        save_json(ACCESS_FILE, access_log)


# ==========================================
# DOMAIN VALIDATION
# ==========================================

def normalize_domain(value):
    if not isinstance(value, str):
        return None
    value = value.strip().lower().rstrip(".")
    if not value or len(value) > 253:
        return None
    try:
        socket.inet_aton(value)
        return None
    except OSError:
        pass
    try:
        value = value.encode("idna").decode("ascii")
    except UnicodeError:
        return None
    for label in value.split("."):
        if (not label or len(label) > 63
                or label.startswith("-") or label.endswith("-")
                or not all(c.isalnum() or c == "-" for c in label)):
            return None
    return value


# ==========================================
# DOMAIN FILTER + ACCESS LOG
# ==========================================

def is_blocked(domain):
    domain = normalize_domain(domain)
    if not domain:
        return False
    with lock:
        return any(
            domain == blocked or domain.endswith("." + blocked)
            for blocked in blocklist
        )


def update_access_log(domain, result, addresses=None):
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    with lock:
        entry = access_log.get(domain)
        if entry:
            entry["count"] = int(entry.get("count", 0)) + 1
            entry["last_seen"] = now
            entry["blocked"] = bool(entry.get("blocked")) or (result == "BLOCKED")
            entry["last_result"] = result
            if addresses:
                entry["addresses"] = addresses
        else:
            access_log[domain] = {
                "count": 1,
                "first_seen": now,
                "last_seen": now,
                "blocked": result == "BLOCKED",
                "last_result": result,
                "addresses": addresses or []
            }
    persist_access_log()


def record_domain(domain, result, addresses=None):
    event = {
        "domain": domain,
        "result": result,
        "addresses": addresses or [],
        "time": datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    }
    with lock:
        domain_events.appendleft(event)
    persist_events()
    update_access_log(domain, result, addresses)


def filtered_dns_lookup(domain):
    domain = normalize_domain(domain)
    if not domain:
        return {"ok": False, "result": "INVALID DOMAIN", "addresses": []}
    if is_blocked(domain):
        record_domain(domain, "BLOCKED")
        return {"ok": False, "result": "BLOCKED", "addresses": []}
    try:
        results = socket.getaddrinfo(domain, None, socket.AF_INET, socket.SOCK_STREAM)
        addresses = sorted({item[4][0] for item in results})
        record_domain(domain, "ALLOWED", addresses)
        return {"ok": True, "result": "ALLOWED", "addresses": addresses}
    except socket.gaierror:
        record_domain(domain, "DNS ERROR")
        return {"ok": False, "result": "DNS ERROR", "addresses": []}


# ==========================================
# BLOCKLIST MANAGEMENT
# ==========================================

def add_domain(domain):
    domain = normalize_domain(domain)
    if not domain:
        return False, "Invalid domain"
    with lock:
        if domain in blocklist:
            return False, "Domain already blocked"
        blocklist.add(domain)
    persist_blocklist()
    return True, domain


def remove_domain(domain):
    domain = normalize_domain(domain)
    if not domain:
        return False, "Invalid domain"
    with lock:
        if domain not in blocklist:
            return False, "Domain not found"
        blocklist.remove(domain)
    persist_blocklist()
    return True, domain


def add_domains_bulk(text):
    added = skipped = invalid = 0
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        domain = normalize_domain(line)
        if not domain:
            invalid += 1
            continue
        with lock:
            if domain in blocklist:
                skipped += 1
                continue
            blocklist.add(domain)
        added += 1
    if added:
        persist_blocklist()
    return added, skipped, invalid


# ==========================================
# WATCHLIST MANAGEMENT (NEW)
# ==========================================

def add_watch(domain):
    domain = normalize_domain(domain)
    if not domain:
        return False, "Invalid domain"
    with lock:
        if domain in watchlist:
            return False, "Already on watchlist"
        watchlist.add(domain)
    persist_watchlist()
    watch_event.set()          # wake worker so it starts resolving immediately
    return True, domain


def remove_watch(domain):
    domain = normalize_domain(domain)
    if not domain:
        return False, "Invalid domain"
    with lock:
        if domain not in watchlist:
            return False, "Not on watchlist"
        watchlist.remove(domain)
    persist_watchlist()
    return True, domain


def clear_access_log():
    with lock:
        access_log.clear()
    persist_access_log()


def generate_hosts_text():
    with lock:
        lines = [
            "# Android Network Shield - generated hosts file",
            "# Copy to /system/etc/hosts on a rooted device.",
            "# Reboot or restart the network stack after editing.",
            "127.0.0.1 localhost",
            "::1 localhost",
            ""
        ]
        for domain in sorted(blocklist):
            lines.append(f"0.0.0.0 {domain}")
        lines.append("")
        return "\n".join(lines)


# ==========================================
# NETWORK MONITOR
# ==========================================

def get_local_ip():
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.connect(("1.1.1.1", 443))
        return sock.getsockname()[0]
    except OSError:
        return "Unavailable"
    finally:
        sock.close()


def connection_test():
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(TIMEOUT)
    start = time.perf_counter()
    try:
        sock.connect(("1.1.1.1", 443))
        latency = round((time.perf_counter() - start) * 1000, 2)
        return True, latency
    except OSError:
        return False, None
    finally:
        sock.close()


def dns_test():
    start = time.perf_counter()
    try:
        socket.getaddrinfo("example.com", 443, socket.AF_INET, socket.SOCK_STREAM)
        latency = round((time.perf_counter() - start) * 1000, 2)
        return f"Working ({latency} ms)"
    except socket.gaierror:
        return "Unavailable"


def monitor_worker():
    while running:
        connected, latency = connection_test()
        result = {
            "connected": connected,
            "latency": latency,
            "local_ip": get_local_ip(),
            "dns": dns_test(),
            "last_check": datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        }
        with lock:
            status.update(result)
            history.appendleft(result.copy())
        persist_history()
        time.sleep(REFRESH_INTERVAL)


def watch_worker():            # NEW
    """Resolve every watched domain every WATCH_INTERVAL seconds — runs whether or not a browser tab is open."""
    while running:
        with lock:
            domains = list(watchlist)

        for domain in domains:
            if not running:
                break
            try:
                filtered_dns_lookup(domain)   # this fills the access log
            except Exception:
                pass
            time.sleep(1)                     # stagger queries a bit

        # Sleep until WATCH_INTERVAL elapses OR add_watch() wakes us
        watch_event.wait(WATCH_INTERVAL)
        watch_event.clear()


# ==========================================
# HTTP API
# ==========================================

class ShieldHandler(BaseHTTPRequestHandler):

    def log_message(self, format, *args):
        pass

    def send_json(self, data, code=200):
        body = json.dumps(data).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def send_text(self, text, filename=None, code=200):
        body = text.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        if filename:
            self.send_header("Content-Disposition", f'attachment; filename="{filename}"')
        self.end_headers()
        self.wfile.write(body)

    def read_json(self):
        try:
            length = int(self.headers.get("Content-Length", 0))
            if length <= 0 or length > 512 * 1024:
                return {}
            return json.loads(self.rfile.read(length))
        except (ValueError, json.JSONDecodeError):
            return {}

    def do_GET(self):
        if self.path in ("/", "/index.html"):
            body = HTML_PAGE.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return

        if self.path == "/api/status":
            with lock:
                data = status.copy()
                data["blocked_count"] = len(blocklist)
                data["logged_count"] = len(access_log)
                data["watch_count"] = len(watchlist)
            self.send_json(data)
            return

        if self.path == "/api/domains":
            with lock:
                data = {"blocked": sorted(blocklist), "events": list(domain_events)}
            self.send_json(data)
            return

        if self.path == "/api/watch":          # NEW
            with lock:
                self.send_json(sorted(watchlist))
            return

        if self.path == "/api/history":
            with lock:
                self.send_json(list(history))
            return

        if self.path == "/api/access_log":
            with lock:
                items = [{"domain": k, **v} for k, v in access_log.items()]
            items.sort(key=lambda e: e.get("last_seen", ""), reverse=True)
            self.send_json(items[:500])
            return

        if self.path == "/api/hosts":
            text = generate_hosts_text()
            with open(HOSTS_OUT, "w", encoding="utf-8") as f:
                f.write(text)
            self.send_text(text, filename="shield_hosts.txt")
            return

        self.send_json({"error": "Not found"}, 404)

    def do_POST(self):
        data = self.read_json()

        if self.path == "/api/add":
            success, message = add_domain(data.get("domain", ""))
            self.send_json({"success": success, "message": message})
            return

        if self.path == "/api/add_bulk":
            a, s, i = add_domains_bulk(data.get("text", ""))
            self.send_json({"added": a, "skipped": s, "invalid": i})
            return

        if self.path == "/api/remove":
            success, message = remove_domain(data.get("domain", ""))
            self.send_json({"success": success, "message": message})
            return

        if self.path == "/api/watch_add":      # NEW
            success, message = add_watch(data.get("domain", ""))
            self.send_json({"success": success, "message": message})
            return

        if self.path == "/api/watch_remove":   # NEW
            success, message = remove_watch(data.get("domain", ""))
            self.send_json({"success": success, "message": message})
            return

        if self.path == "/api/test":
            self.send_json(filtered_dns_lookup(data.get("domain", "")))
            return

        if self.path == "/api/clear_access":
            clear_access_log()
            self.send_json({"success": True})
            return

        if self.path == "/api/reset":
            reset_all_data()
            load_data()
            with lock:
                status.clear()
                status.update({
                    "connected": False, "latency": None,
                    "local_ip": "Unknown", "dns": "Checking...",
                    "last_check": "Not checked"
                })
            self.send_json({"success": True})
            return

        self.send_json({"error": "Not found"}, 404)


# ==========================================
# DASHBOARD INTERFACE
# ==========================================

HTML_PAGE = r"""
<!DOCTYPE html>
<html>
<head>
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Android Network Shield</title>
<style>
*{box-sizing:border-box}
body{margin:0;padding:18px;background:#080d18;color:#e8edf7;font-family:Arial,sans-serif}
.container{max-width:650px;margin:auto}
.header{padding:20px 0}
.header small{color:#8d9bb5;letter-spacing:2px}
h1{font-size:25px;margin-bottom:5px}
.subtitle{color:#8d9bb5}
.warn{background:#2b1a10;border:1px solid #a05a25;color:#ffcf9c;padding:12px;border-radius:10px;font-size:13px;margin-bottom:15px;line-height:1.5}
.card{background:#111a2b;border:1px solid #25334b;border-radius:15px;padding:18px;margin-bottom:15px}
.status{display:flex;align-items:center;gap:12px}
.dot{width:12px;height:12px;background:#e05a62;border-radius:50%}
.dot.online{background:#35d49a;box-shadow:0 0 12px #35d49a}
.big{font-size:22px;font-weight:bold}
.muted{color:#8998b2;font-size:13px}
.stats{display:grid;grid-template-columns:1fr 1fr;gap:12px}
.stat{background:#0b1322;padding:15px;border-radius:12px}
.stat strong{display:block;font-size:19px;margin-top:8px}
h2{font-size:17px;margin:0 0 10px 0}
input,textarea{width:100%;padding:12px;margin:7px 0;border:1px solid #34445e;background:#080f1d;color:white;border-radius:9px;font-size:14px;font-family:inherit}
textarea{min-height:90px;resize:vertical}
button{border:0;border-radius:9px;padding:11px 14px;margin:5px 3px 5px 0;background:#2879f5;color:white;font-weight:bold;font-size:13px;cursor:pointer}
button.remove{background:#a93646;padding:7px 11px;font-size:12px}
button.secondary{background:#263650}
button.danger{background:#7c2836}
.result{margin-top:10px;color:#35d49a;overflow-wrap:anywhere;font-size:13px}
.domain{background:#0b1322;border-radius:10px;padding:11px;margin-top:8px;overflow-wrap:anywhere;font-size:13px}
.domain-row{display:flex;justify-content:space-between;align-items:center;gap:8px}
.tag{font-size:11px;color:#35d49a;font-weight:bold}
.tag.blocked{color:#ff6b75}
.tag.error{color:#eab75b}
.pill{display:inline-block;background:#1d2941;color:#9cb2d3;font-size:11px;padding:2px 7px;border-radius:8px;margin-left:6px}
.footer{color:#72819c;font-size:12px;text-align:center;padding:20px 0;line-height:1.6}
.access-item{display:flex;justify-content:space-between;align-items:center;gap:6px;padding:8px 0;border-bottom:1px solid #1a2438;font-size:13px}
.access-item:last-child{border-bottom:0}
.access-meta{color:#8998b2;font-size:11px}
.live{color:#35d49a;font-size:11px;letter-spacing:1px}
</style>
</head>
<body>
<div class="container">

<div class="header">
    <small>NETWORK SECURITY</small>
    <h1>ANDROID NETWORK SHIELD</h1>
    <div class="subtitle">Local DNS filter + access log <span class="live">●</span> running in background</div>
</div>

<div class="warn">
    <b>Runs independently of this tab.</b> Close the tab, reopen later, everything
    that happened meanwhile is in the access log. If Android kills Pydroid
    itself, disable battery optimization for Pydroid.<br><br>
    <b>Note:</b> this app cannot intercept other apps' traffic without root or
    a VPN service. It filters domains <i>you</i> point at it and can export a
    hosts file for rooted devices.
</div>

<div class="card">
    <div class="status">
        <div class="dot" id="dot"></div>
        <div>
            <div class="big" id="connection">CHECKING</div>
            <div class="muted" id="lastcheck">Waiting for monitor...</div>
        </div>
    </div>
</div>

<div class="stats">
    <div class="stat"><span class="muted">LATENCY</span><strong id="latency">--</strong></div>
    <div class="stat"><span class="muted">LOCAL IP</span><strong id="ip">--</strong></div>
    <div class="stat"><span class="muted">DNS STATUS</span><strong id="dns">--</strong></div>
    <div class="stat"><span class="muted">BLOCKED</span><strong id="count">0</strong></div>
</div>

<div class="card" style="margin-top:15px">
    <h2>Watchlist (background) <span class="pill" id="watchCount">0</span></h2>
    <div class="muted">Domains here are resolved every ~60 s <b>even when this tab is closed</b>, so the access log keeps filling up.</div>
    <input id="watchDomain" placeholder="example.com">
    <button onclick="addWatch()">Add to watchlist</button>
    <div class="result" id="watchResult"></div>
    <div id="watchList" style="margin-top:10px"></div>
</div>

<div class="card">
    <h2>Test &amp; log a domain</h2>
    <div class="muted">One-shot test (also logs the domain).</div>
    <input id="testDomain" placeholder="example.com">
    <button onclick="testDomain()">Test &amp; log</button>
    <div class="result" id="testResult"></div>
</div>

<div class="card">
    <h2>Block a domain</h2>
    <input id="addDomain" placeholder="ads.example.com">
    <button onclick="addDomain()">Block domain</button>
    <div class="result" id="addResult"></div>
</div>

<div class="card">
    <h2>Bulk import</h2>
    <div class="muted">One domain per line. Lines starting with # are ignored.</div>
    <textarea id="bulk" placeholder="ads.example.com&#10;tracker.example.org"></textarea>
    <button onclick="bulkAdd()">Import list</button>
    <div class="result" id="bulkResult"></div>
</div>

<div class="card">
    <h2>Blocked domains</h2>
    <div id="blockedList" class="muted">Loading...</div>
</div>

<div class="card">
    <h2>Access log <span class="pill" id="logCount">0</span></h2>
    <div class="muted">Every domain queried through the filter, with hit counts.</div>
    <div id="accessLog" style="margin-top:10px">Loading...</div>
    <button class="secondary" onclick="refreshLog()">Refresh</button>
    <button class="danger" onclick="clearLog()">Clear log</button>
</div>

<div class="card">
    <h2>Recent activity</h2>
    <div id="events" class="muted">No activity yet.</div>
</div>

<div class="card">
    <h2>Export hosts file</h2>
    <div class="muted">Download the generated hosts file. On a rooted device:
        <code>su -c "cp shield_hosts.txt /system/etc/hosts"</code>
    </div>
    <a href="/api/hosts"><button>Download hosts file</button></a>
</div>

<div class="card">
    <h2>Connection history</h2>
    <div id="history" class="muted">Loading...</div>
</div>

<div class="card" style="border-color:#7c2836">
    <h2 style="color:#ff8b95">Danger zone</h2>
    <div class="muted">Delete every stored file — blocklist, watchlist, events, history, access log, hosts export.</div>
    <button class="danger" onclick="wipeAll()" style="margin-top:10px">Wipe ALL data</button>
    <div class="result" id="wipeResult"></div>
</div>

<div class="footer">
    ANDROID NETWORK SHIELD · LOCAL DASHBOARD
    <br><br>
    Not a system-wide VPN.
</div>

</div>

<script>
async function api(path, data) {
    const options = data ? {
        method: "POST",
        headers: {"Content-Type": "application/json"},
        body: JSON.stringify(data)
    } : {};
    const response = await fetch(path, options);
    return await response.json();
}

function el(tag, cls, text) {
    const n = document.createElement(tag);
    if (cls) n.className = cls;
    if (text !== undefined) n.textContent = text;
    return n;
}

async function refresh() {
    try {
        const s = await api("/api/status");
        document.getElementById("connection").textContent =
            s.connected ? "CONNECTED" : "OFFLINE";
        document.getElementById("dot").className =
            s.connected ? "dot online" : "dot";
        document.getElementById("latency").textContent =
            s.latency === null ? "--" : s.latency + " ms";
        document.getElementById("ip").textContent = s.local_ip;
        document.getElementById("dns").textContent = s.dns;
        document.getElementById("count").textContent = s.blocked_count;
        document.getElementById("lastcheck").textContent = s.last_check;

        const d = await api("/api/domains");
        const bl = document.getElementById("blockedList");
        bl.innerHTML = "";
        if (!d.blocked.length) bl.textContent = "No blocked domains yet.";
        d.blocked.forEach(domain => {
            const row = el("div", "domain domain-row");
            row.appendChild(el("span", "", domain));
            const btn = el("button", "remove", "Remove");
            btn.onclick = () => removeDomain(domain);
            row.appendChild(btn);
            bl.appendChild(row);
        });

        const w = await api("/api/watch");
        document.getElementById("watchCount").textContent = w.length;
        const wl = document.getElementById("watchList");
        wl.innerHTML = "";
        if (!w.length) wl.textContent = "No watched domains yet.";
        w.forEach(domain => {
            const row = el("div", "domain domain-row");
            row.appendChild(el("span", "", domain));
            const btn = el("button", "remove", "Remove");
            btn.onclick = () => removeWatch(domain);
            row.appendChild(btn);
            wl.appendChild(row);
        });

        const ev = document.getElementById("events");
        ev.innerHTML = "";
        if (!d.events.length) ev.textContent = "No domain activity yet.";
        d.events.forEach(item => {
            const row = el("div", "domain");
            row.appendChild(el("div", "", item.domain));
            const tag = el("div", "tag " + (
                item.result === "BLOCKED" ? "blocked" :
                item.result === "DNS ERROR" ? "error" : ""
            ), item.result);
            row.appendChild(tag);
            row.appendChild(el("div", "muted", item.time));
            if (item.addresses && item.addresses.length)
                row.appendChild(el("div", "muted", item.addresses.join(", ")));
            ev.appendChild(row);
        });

        const h = await api("/api/history");
        const hist = document.getElementById("history");
        hist.innerHTML = "";
        if (!h.length) hist.textContent = "No history yet.";
        h.slice(0, 8).forEach(item => {
            hist.appendChild(el("div", "domain",
                (item.connected ? "ONLINE" : "OFFLINE") +
                " | " + (item.latency ?? "--") + " ms | " + item.last_check));
        });
    } catch (error) {
        document.getElementById("connection").textContent = "SERVER DISCONNECTED";
    }
}

async function refreshLog() {
    try {
        const items = await api("/api/access_log");
        document.getElementById("logCount").textContent = items.length;
        const box = document.getElementById("accessLog");
        box.innerHTML = "";
        if (!items.length) { box.textContent = "No domains logged yet."; return; }
        items.forEach(item => {
            const row = el("div", "access-item");
            const left = el("div", "");
            left.appendChild(el("div", "", item.domain));
            left.appendChild(el("div", "access-meta",
                "hits: " + item.count +
                " · first: " + (item.first_seen || "--") +
                " · last: " + (item.last_seen || "--")));
            row.appendChild(left);
            row.appendChild(el("span", "tag " + (item.blocked ? "blocked" : ""),
                item.blocked ? "BLOCKED" : (item.last_result || "OK")));
            box.appendChild(row);
        });
    } catch (e) { console.error(e); }
}

async function testDomain() {
    const domain = document.getElementById("testDomain").value;
    const r = await api("/api/test", {domain});
    document.getElementById("testResult").textContent =
        r.result + (r.addresses.length ? " — " + r.addresses.join(", ") : "");
    refresh(); refreshLog();
}

async function addDomain() {
    const domain = document.getElementById("addDomain").value;
    const r = await api("/api/add", {domain});
    document.getElementById("addResult").textContent =
        r.success ? "BLOCKED: " + r.message : r.message;
    document.getElementById("addDomain").value = "";
    refresh();
}

async function addWatch() {
    const domain = document.getElementById("watchDomain").value;
    const r = await api("/api/watch_add", {domain});
    document.getElementById("watchResult").textContent =
        r.success ? "WATCHING: " + r.message : r.message;
    document.getElementById("watchDomain").value = "";
    refresh();
}

async function removeWatch(domain) {
    await api("/api/watch_remove", {domain});
    refresh();
}

async function bulkAdd() {
    const text = document.getElementById("bulk").value;
    const r = await api("/api/add_bulk", {text});
    document.getElementById("bulkResult").textContent =
        `added: ${r.added}, skipped: ${r.skipped}, invalid: ${r.invalid}`;
    refresh();
}

async function removeDomain(domain) {
    await api("/api/remove", {domain});
    refresh();
}

async function clearLog() {
    if (!confirm("Clear access log?")) return;
    await api("/api/clear_access", {});
    refreshLog();
}

async function wipeAll() {
    if (!confirm("Wipe ALL data? This deletes the blocklist, watchlist, events, history and access log. Cannot be undone.")) return;
    await api("/api/reset", {});
    document.getElementById("wipeResult").textContent = "All data wiped.";
    refresh(); refreshLog();
}

// When the tab becomes visible again after being backgrounded, refresh immediately
document.addEventListener("visibilitychange", () => {
    if (!document.hidden) { refresh(); refreshLog(); }
});

refresh();
refreshLog();
setInterval(refresh, 2000);
setInterval(refreshLog, 3000);
</script>

</body>
</html>
"""


# ==========================================
# START SERVER
# ==========================================

def main():
    global running

    if RESET_ON_START:
        print("RESET_ON_START is enabled — wiping existing data...")
        reset_all_data()

    load_data()

    print("\n" + "=" * 45)
    print(APP_NAME)
    print("=" * 45)

    monitor = threading.Thread(target=monitor_worker, daemon=True)
    monitor.start()

    watcher = threading.Thread(target=watch_worker, daemon=True)   # NEW
    watcher.start()

    server = None
    for port in range(PORT, PORT + 10):
        try:
            server = ThreadingHTTPServer((HOST, port), ShieldHandler)
            break
        except OSError:
            continue

    if server is None:
        running = False
        print("Could not start local dashboard server.")
        return

    print("\nDashboard server started.")
    print(f"Open Chrome: http://127.0.0.1:{server.server_port}")
    print(f"Background watch worker: every {WATCH_INTERVAL}s per watched domain.")
    print("Server keeps running even if you close the browser tab.")
    print("Press CTRL+C in Pydroid to stop.")

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopping Network Shield...")
    finally:
        running = False
        watch_event.set()          # wake worker so it can exit
        server.shutdown()
        server.server_close()
        monitor.join(timeout=2)
        watcher.join(timeout=2)
        print("Network Shield stopped.")


if __name__ == "__main__":
    main()