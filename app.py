import socket, ssl, time, uuid, ipaddress
from urllib.parse import urlparse
import requests
from flask import Flask, request, jsonify

app = Flask(__name__)

UA = {"User-Agent": "VulnScan-Student-Project"}
PENALTY = {"critical": 25, "high": 15, "medium": 8, "low": 3}
ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}

# ---------- Knowledge cards: what, how attackers abuse it, fix ----------
CARDS = {
    "hsts": ("HSTS header missing", "medium",
        "Without HSTS, an attacker on the same network (like public Wi-Fi) can push a visitor onto the unencrypted version of the site and read or change their data.",
        "Add the header: Strict-Transport-Security: max-age=31536000; includeSubDomains"),
    "csp": ("Content-Security-Policy missing", "medium",
        "Without CSP, if an attacker manages to inject a script into a page (XSS), the browser runs it freely and it can steal sessions or data.",
        "Add a Content-Security-Policy header that only allows scripts from your own domain."),
    "xfo": ("Clickjacking protection missing", "low",
        "An attacker can load your site invisibly inside their own page and trick users into clicking buttons they cannot see.",
        "Add X-Frame-Options: DENY (or use CSP frame-ancestors)."),
    "xcto": ("X-Content-Type-Options missing", "low",
        "Browsers may guess file types, which can let an attacker's uploaded file run as a script.",
        "Add X-Content-Type-Options: nosniff"),
    "refpol": ("Referrer-Policy missing", "low",
        "Full page URLs, which may hold tokens or private info, can leak to other sites when users click links.",
        "Add Referrer-Policy: strict-origin-when-cross-origin"),
    "leak": ("Server technology/version is exposed", "low",
        "Attackers read the version and search for known bugs in that exact software.",
        "Hide or remove the Server and X-Powered-By headers in your server settings."),
    "noredirect": ("HTTP does not redirect to HTTPS", "high",
        "Users who type the plain http address stay on an unencrypted connection, so attackers on the network can read passwords and cookies.",
        "Set up a permanent redirect from HTTP to HTTPS on your host."),
    "nohttps": ("HTTPS not working", "critical",
        "All traffic travels unencrypted, so anyone between the user and the server can read or alter it.",
        "Install a valid SSL certificate (free from Let's Encrypt) and serve the site over HTTPS."),
    "badcert": ("SSL certificate invalid", "high",
        "Browsers show warnings, and users get used to clicking past them, which attackers can exploit with fake sites.",
        "Renew or reinstall a valid certificate that matches your domain."),
    "certsoon": ("SSL certificate expires soon", "medium",
        "Once it expires, browsers block the site and users learn to ignore security warnings.",
        "Renew the certificate now and turn on auto-renewal."),
}

PORT_CARDS = {
    21: ("FTP", "high",
        "FTP sends passwords in plain text, and attackers on the network can read them or guess logins.",
        "Disable FTP, or use SFTP instead and block port 21 in the firewall."),
    22: ("SSH", "medium",
        "Attackers constantly try password guessing (brute force) against SSH from the internet.",
        "Use key-based login, disable password login, and limit access by IP."),
    23: ("Telnet", "critical",
        "Telnet has no encryption, so anyone can capture the login and take over the machine.",
        "Disable Telnet and use SSH."),
    445: ("SMB", "high",
        "SMB file sharing exposed to the internet has been used by ransomware and worms.",
        "Block port 445 from the internet and keep systems patched."),
    3306: ("MySQL database", "high",
        "A database open to the internet can be attacked with password guessing or unpatched bugs.",
        "Close the port in the firewall and allow only your app server."),
    3389: ("Remote Desktop", "high",
        "Exposed Remote Desktop is a top target for password attacks and ransomware.",
        "Put it behind a VPN and enable multi-factor login."),
    5432: ("PostgreSQL database", "high",
        "A database open to the internet can be attacked with password guessing or unpatched bugs.",
        "Close the port in the firewall and allow only your app server."),
    6379: ("Redis", "high",
        "Redis often has no password by default, so anyone who connects can read or change data.",
        "Bind to localhost only and set a strong password."),
    8080: ("Alternate web port", "low",
        "Test or admin tools are often left running here, and they are usually less protected.",
        "Close it if unused, or protect it with login and HTTPS."),
    27017: ("MongoDB", "high",
        "Open MongoDB servers without a password have been wiped and held for ransom.",
        "Enable authentication and block the port from the internet."),
}

EXPOSED = {
    "/.env": ("Environment file exposed", "critical",
        "These files hold passwords, database logins and API keys. An attacker who downloads it can log in to your services directly.",
        "Delete it from the public folder, block dotfiles in the server, and change every secret that was inside.",
        lambda ct, t: "html" not in ct and "=" in t),
    "/.git/config": ("Git repository exposed", "critical",
        "Attackers can download your whole source code and history, then hunt for passwords and weaknesses at their leisure.",
        "Block access to the .git folder on the server and never deploy it to the public folder.",
        lambda ct, t: "[core]" in t),
    "/backup.zip": ("Backup file exposed", "high",
        "Backups contain full copies of site code or data, and attackers find them with simple guessing.",
        "Remove backups from the web folder and store them privately.",
        lambda ct, t: "html" not in ct),
    "/backup.sql": ("Database backup exposed", "critical",
        "A database dump can contain every user's details and password hashes.",
        "Remove it from the web folder immediately and treat the data as leaked.",
        lambda ct, t: "html" not in ct),
    "/database.sql": ("Database backup exposed", "critical",
        "A database dump can contain every user's details and password hashes.",
        "Remove it from the web folder immediately and treat the data as leaked.",
        lambda ct, t: "html" not in ct),
    "/phpinfo.php": ("PHP info page exposed", "medium",
        "It reveals server versions, paths and settings that help attackers plan targeted attacks.",
        "Delete the file from the live server.",
        lambda ct, t: "PHP Version" in t),
    "/admin": ("Admin page publicly reachable", "low",
        "A public admin login invites constant password guessing.",
        "Restrict it by IP, use strong passwords with multi-factor login, or move it to a hard-to-guess path.",
        lambda ct, t: "html" in ct),
}

CARDS.update({
    "cookie": ("Cookie missing security flags", "medium",
        "Without Secure and HttpOnly, a cookie can travel over unencrypted connections or be read by injected scripts, which lets attackers steal a logged-in session.",
        "Set cookies with Secure, HttpOnly and SameSite=Lax (or Strict)."),
    "cors": ("CORS allows any website", "low",
        "With a wildcard origin, any website can read this site's responses from a visitor's browser. This matters if the site ever returns private data.",
        "Allow only the specific origins you trust instead of *."),
    "tls": ("Outdated TLS version accepted", "high",
        "TLS 1.0 and 1.1 have known weaknesses, and an attacker who can intercept traffic may downgrade the connection and decrypt it.",
        "Disable TLS 1.0 and 1.1 and allow only TLS 1.2 and 1.3."),
})

def owasp_for(title):
    t = title.lower()
    if "admin" in t:
        return "Broken Access Control"
    if any(k in t for k in ("https", "ssl", "tls", "certificate", "hsts")):
        return "Cryptographic Failures"
    return "Security Misconfiguration"

# ---------- Helpers ----------
def add(findings, key, extra=""):
    title, risk, attack, fix = CARDS[key]
    findings.append({"title": title + extra, "risk": risk,
                     "attack": attack, "fix": fix})

def get_host(raw):
    raw = raw.strip()
    if not raw.startswith("http"):
        raw = "https://" + raw
    return urlparse(raw).hostname

def finish(findings):
    findings.sort(key=lambda f: ORDER[f["risk"]])
    for f in findings:
        f["owasp"] = owasp_for(f["title"])
    score = max(0, 100 - sum(PENALTY[f["risk"]] for f in findings))
    return score

# ---------- Checks ----------
def check_cert(host, findings):
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((host, 443), timeout=8) as s:
            with ctx.wrap_socket(s, server_hostname=host) as ss:
                cert = ss.getpeercert()
        days = (ssl.cert_time_to_seconds(cert["notAfter"]) - time.time()) / 86400
        if days < 14:
            add(findings, "certsoon", " (" + str(int(days)) + " days left)")
    except ssl.SSLError:
        add(findings, "badcert")
    except Exception:
        pass

def scan_ports(host, findings):
    for port, (name, risk, attack, fix) in PORT_CARDS.items():
        try:
            with socket.create_connection((host, port), timeout=1.5):
                findings.append({"title": "Port " + str(port) + " open (" + name + ")",
                                 "risk": risk, "attack": attack, "fix": fix})
        except Exception:
            pass

def fetch_start(url):
    try:
        r = requests.get(url, timeout=8, stream=True,
                         allow_redirects=False, headers=UA)
        ct = r.headers.get("Content-Type", "").lower()
        chunk = next(r.iter_content(2048), b"")
        code = r.status_code
        r.close()
        return code, ct, chunk.decode("utf-8", "ignore")
    except Exception:
        return None, "", ""

def check_exposed(host, findings):
    # Baseline: what the site returns for a page that does not exist
    _, _, base = fetch_start("https://" + host + "/" + uuid.uuid4().hex)
    for path, (title, risk, attack, fix, test) in EXPOSED.items():
        status, ct, text = fetch_start("https://" + host + path)
        if status != 200 or text == base:
            continue
        if test(ct, text):
            findings.append({"title": title + " (" + path + ")", "risk": risk,
                             "attack": attack, "fix": fix})

def check_cookies(r, findings):
    try:
        cookies = r.raw.headers.getlist("Set-Cookie")
    except Exception:
        return
    for c in cookies:
        parts = [p.strip().lower() for p in c.split(";")[1:]]
        if "secure" not in parts or "httponly" not in parts:
            add(findings, "cookie", " (" + c.split("=")[0] + ")")

def check_cors(h, findings):
    if h.get("access-control-allow-origin") == "*":
        add(findings, "cors")

def check_tls(host, findings):
    for name, ver in (("1.0", ssl.TLSVersion.TLSv1), ("1.1", ssl.TLSVersion.TLSv1_1)):
        try:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            try:
                ctx.set_ciphers("ALL:@SECLEVEL=0")
            except ssl.SSLError:
                pass
            ctx.minimum_version = ver
            ctx.maximum_version = ver
            with socket.create_connection((host, 443), timeout=6) as sock:
                with ctx.wrap_socket(sock, server_hostname=host):
                    add(findings, "tls", " (TLS " + name + ")")
                    return
        except Exception:
            pass

def run_scan(host):
    findings = []

    try:
        r = requests.get("https://" + host, timeout=10, headers=UA)
    except requests.exceptions.SSLError:
        add(findings, "badcert")
        return findings, finish(findings)
    except Exception:
        add(findings, "nohttps")
        return findings, finish(findings)

    h = {k.lower(): v for k, v in r.headers.items()}
    if "strict-transport-security" not in h:
        add(findings, "hsts")
    if "content-security-policy" not in h:
        add(findings, "csp")
    if "x-frame-options" not in h and "frame-ancestors" not in h.get("content-security-policy", ""):
        add(findings, "xfo")
    if "x-content-type-options" not in h:
        add(findings, "xcto")
    if "referrer-policy" not in h:
        add(findings, "refpol")

    server = h.get("server", "")
    leak = h.get("x-powered-by") or (server if any(c.isdigit() for c in server) else None)
    if leak:
        add(findings, "leak", " (" + leak + ")")

    try:
        p = requests.get("http://" + host, timeout=8,
                         allow_redirects=False, headers=UA)
        loc = p.headers.get("Location", "")
        if not (p.status_code in (301, 302, 307, 308) and loc.startswith("https")):
            add(findings, "noredirect")
    except Exception:
        pass

    check_cert(host, findings)
    check_exposed(host, findings)
    check_cookies(r, findings)
    check_cors(h, findings)
    check_tls(host, findings)
    return findings, finish(findings)

# ---------- Routes (stage 4: ownership, rate limit, logging) ----------
import json, os, secrets
from datetime import datetime

DB_FILE = "verify.json"
LOG_FILE = "scan_log.txt"
MAX_SCANS = 5
WINDOW = 3600
LOCAL = ("127.0.0.1", "localhost")
DEPLOYED = bool(os.environ.get("RENDER"))
hits = {}

def load_db():
    if os.path.exists(DB_FILE):
        with open(DB_FILE) as f:
            return json.load(f)
    return {}

def save_db(db):
    with open(DB_FILE, "w") as f:
        json.dump(db, f)

def log(action, host, result):
    line = (datetime.now().strftime("%Y-%m-%d %H:%M:%S") + " | " +
            client_ip() + " | " + action + " | " +
            host + " | " + result + "\n")
    with open(LOG_FILE, "a") as f:
        f.write(line)
    print(line.strip(), flush=True)

def client_ip():
    fwd = request.headers.get("X-Forwarded-For", "")
    return fwd.split(",")[0].strip() if fwd else str(request.remote_addr)

def rate_limited():
    now = time.time()
    keys = ((client_ip(), MAX_SCANS), ("__all__", 60))
    for key, cap in keys:
        recent = [t for t in hits.get(key, []) if now - t < WINDOW]
        hits[key] = recent
        if len(recent) >= cap:
            return True
    for key, cap in keys:
        hits[key].append(now)
    return False

def is_verified(host):
    if host in LOCAL and not DEPLOYED:
        return True
    return load_db().get(host, {}).get("verified", False)

def public_host(host):
    if host in LOCAL and not DEPLOYED:
        return True
    try:
        infos = socket.getaddrinfo(host, None)
    except Exception:
        return False
    for info in infos:
        if not ipaddress.ip_address(info[4][0].split("%")[0]).is_global:
            return False
    return True

def clean_host(param):
    host = get_host(request.args.get(param, ""))
    host = host.lower() if host else None
    if host and not public_host(host):
        return None
    return host

@app.route("/")
def home():
    return app.send_static_file("index.html")

@app.route("/verify/start")
def verify_start():
    host = clean_host("url")
    if not host:
        return jsonify({"error": "Provide a valid public site address"}), 400
    db = load_db()
    if host not in db:
        db[host] = {"token": secrets.token_hex(16), "verified": False}
        save_db(db)
    log("verify_start", host, "ok")
    return jsonify({
        "target": host,
        "token": db[host]["token"],
        "do_this": "Create a file named vulnscan-verify.txt in the root of your site, containing only the token. Redeploy, then open /verify/check?url=" + host})

@app.route("/verify/check")
def verify_check():
    host = clean_host("url")
    if not host:
        return jsonify({"error": "Provide a valid public site address"}), 400
    db = load_db()
    if host not in db:
        return jsonify({"error": "Run /verify/start?url=" + host + " first"}), 400
    status, ct, text = fetch_start("https://" + host + "/vulnscan-verify.txt")
    if status == 200 and text.strip() == db[host]["token"]:
        db[host]["verified"] = True
        save_db(db)
        log("verify_check", host, "verified")
        return jsonify({"target": host, "verified": True})
    log("verify_check", host, "failed")
    return jsonify({"target": host, "verified": False,
                    "hint": "File not found or token does not match. Check the file name and content, and wait for the redeploy."}), 403

@app.route("/scan")
def scan():
    host = clean_host("url")
    if not host:
        return jsonify({"error": "Provide a valid public site address"}), 400
    if not is_verified(host):
        log("scan", host, "blocked-not-verified")
        return jsonify({"error": "Ownership not verified.",
                        "next": "/verify/start?url=" + host}), 403
    if rate_limited():
        log("scan", host, "blocked-rate-limit")
        return jsonify({"error": "Too many scans. Try again later."}), 429
    findings, score = run_scan(host)
    log("scan", host, "score " + str(score))
    return jsonify({"target": host, "score": score,
                    "issues": len(findings), "findings": findings})

@app.route("/ports")
def ports():
    host = clean_host("host")
    if not host:
        return jsonify({"error": "Provide a valid public site address"}), 400
    if not is_verified(host):
        log("ports", host, "blocked-not-verified")
        return jsonify({"error": "Ownership not verified.",
                        "next": "/verify/start?url=" + host}), 403
    if rate_limited():
        log("ports", host, "blocked-rate-limit")
        return jsonify({"error": "Too many scans. Try again later."}), 429
    findings = []
    scan_ports(host, findings)
    finish(findings)
    log("ports", host, str(len(findings)) + " open")
    return jsonify({"target": host, "open_risky_ports": len(findings),
                    "findings": findings})

@app.after_request
def security_headers(resp):
    resp.headers["Content-Security-Policy"] = (
        "default-src 'self'; script-src 'self'; "
        "style-src 'self' https://fonts.googleapis.com; "
        "font-src https://fonts.gstatic.com; img-src 'self' data:; "
        "connect-src 'self'; frame-ancestors 'none'; "
        "base-uri 'self'; form-action 'self'")
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    resp.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
    if request.is_secure or request.headers.get("X-Forwarded-Proto") == "https":
        resp.headers["Strict-Transport-Security"] = "max-age=31536000"
    return resp

@app.route("/vulnscan-verify.txt")
def own_verify():
    own = os.environ.get("RENDER_EXTERNAL_HOSTNAME", "").lower()
    if own and request.host.lower() == own:
        token = load_db().get(own, {}).get("token", "")
        if token:
            return token, 200, {"Content-Type": "text/plain"}
    return "Not found", 404

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000)
