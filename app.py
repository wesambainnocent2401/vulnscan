"""
VulnScan - passive website security scanner (Flask backend).

What it does
------------
Checks a website that the user OWNS and returns a structured report:
  * what was scanned (one entry per check, with the detail of each test)
  * the findings, one by one, with risk, evidence, attack idea and fix

Safety design
-------------
  * Ownership is proven with a token file (/vulnscan-verify.txt) and is
    re-checked live at the start of EVERY scan.
  * The target hostname is resolved once, must be a public address, and
    every connection of the scan is pinned to that one IP address.
    (This blocks DNS-rebinding and access to private networks.)
  * Checks are passive: no exploitation, no logins, no payloads.
  * Per-visitor and global rate limits, and a cap on parallel scans.
  * File contents of exposed files are never stored or returned.

Run locally:   python app.py
Run on Render: gunicorn --bind 0.0.0.0:$PORT --workers 1 --threads 4 --timeout 120 app:app
"""

import ipaddress
import json
import logging
import os
import re
import secrets
import socket
import ssl
import tempfile
import threading
import time
import warnings
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from urllib.parse import urlparse

import requests
from flask import Flask, jsonify, request, send_from_directory
from requests.adapters import HTTPAdapter
from urllib3.exceptions import HTTPError as Urllib3Error
from werkzeug.middleware.proxy_fix import ProxyFix

# ----------------------------------------------------------------------------
# Configuration
# ----------------------------------------------------------------------------

VERSION = "4.0"
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
STATIC_DIR = os.path.join(BASE_DIR, "static")

app = Flask(__name__, static_folder=STATIC_DIR, static_url_path="/static")
app.config["MAX_CONTENT_LENGTH"] = 64 * 1024
try:
    app.json.sort_keys = False
except AttributeError:  # very old Flask
    pass

ON_RENDER = bool(os.environ.get("RENDER"))
if ON_RENDER:
    # Render terminates TLS in front of the app and sets forwarded headers.
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)

USER_AGENT = "VulnScan/" + VERSION + " (owner-authorised passive checks)"
CONNECT_TIMEOUT = 4
READ_TIMEOUT = 6
PORT_TIMEOUT = 2.0
SCAN_DEADLINE = 85            # seconds; keep below the gunicorn --timeout (120)
SAMPLE_BYTES = 1024           # most that is ever read from a probed file

RATE_WINDOW = 3600
MAX_SCANS_PER_HOUR = 5        # per visitor
MAX_GLOBAL_SCANS_PER_HOUR = 60
MAX_VERIFY_PER_HOUR = 40      # ownership checks per visitor
MAX_RECORDS = 5000            # cap on stored ownership tokens
MAX_PARALLEL_SCANS = 2

VERIFY_PATH = "/vulnscan-verify.txt"
DB_FILE = os.environ.get("VULNSCAN_DB", os.path.join(BASE_DIR, "verify.json"))

# Only changed by automated tests (a private test certificate authority).
TLS_VERIFY = True
TLS_CAFILE = None

PENALTY = {"critical": 25, "high": 15, "medium": 8, "low": 3}
RISK_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}

NET_ERRORS = (requests.exceptions.RequestException, Urllib3Error, OSError)

logging.basicConfig(level=logging.INFO,
                    format="%(asctime)s %(levelname)s %(message)s")
logger = logging.getLogger("vulnscan")

db_lock = threading.RLock()
rate_lock = threading.Lock()
rate_hits = {}
scan_slots = threading.BoundedSemaphore(MAX_PARALLEL_SCANS)

# ----------------------------------------------------------------------------
# Knowledge cards: what each problem is, how it is abused, how to fix it
# ----------------------------------------------------------------------------

A01 = "Broken Access Control"
A02 = "Cryptographic Failures"
A05 = "Security Misconfiguration"


def card(title, risk, owasp, attack, fix):
    return {"title": title, "risk": risk, "owasp": owasp,
            "attack": attack, "fix": fix}


CARDS = {
    "no_https": card(
        "HTTPS is not available", "critical", A02,
        "Without HTTPS, everything visitors send or receive (logins, forms, "
        "cookies) travels unencrypted and can be read or changed by anyone "
        "on the network path, such as public Wi-Fi.",
        "Install a valid certificate (free from Let's Encrypt or your host) "
        "and serve the whole site over HTTPS."),
    "http_redirect": card(
        "HTTP does not redirect to HTTPS", "high", A02,
        "Visitors who type or follow a plain http:// address stay on an "
        "unencrypted connection, where an attacker on the network can read "
        "or alter the traffic.",
        "Add a permanent (301) redirect from HTTP to HTTPS in your hosting "
        "or web-server settings."),
    "cert_expired": card(
        "SSL certificate has expired", "high", A02,
        "Browsers show a full-page warning, and people learn to click past "
        "security warnings, which attackers with fake sites rely on.",
        "Renew and install the certificate, and turn on automatic renewal."),
    "cert_soon": card(
        "SSL certificate expires soon", "medium", A02,
        "When the certificate expires the site will start showing browser "
        "warnings and some apps will refuse to connect.",
        "Renew the certificate now and enable automatic renewal."),
    "cert_untrusted": card(
        "SSL certificate is not trusted", "high", A02,
        "Browsers cannot confirm who the server is, so visitors get warnings "
        "and cannot tell the real site from an impostor.",
        "Install a certificate from a trusted authority with the full "
        "certificate chain."),
    "cert_mismatch": card(
        "SSL certificate does not match the domain", "high", A02,
        "The certificate was issued for a different name, so browsers show "
        "warnings and cannot confirm the site's identity.",
        "Issue a certificate that includes this exact domain name."),
    "tls_old": card(
        "Outdated TLS versions accepted", "high", A02,
        "TLS 1.0 and 1.1 have known weaknesses. An attacker who can "
        "intercept traffic may be able to force a weaker connection.",
        "Disable TLS 1.0 and 1.1 and allow only TLS 1.2 and 1.3."),
    "tls_modern": card(
        "No modern TLS version available", "high", A02,
        "The server accepted neither TLS 1.2 nor TLS 1.3, so connections "
        "rely on outdated encryption or fail for current browsers.",
        "Enable TLS 1.2 and TLS 1.3 in your server or hosting settings."),
    "hsts": card(
        "HSTS header missing", "medium", A02,
        "Without HSTS, a browser may first try the unencrypted version of "
        "the site, giving an attacker on the same network a chance to "
        "intercept that first request.",
        "Send: Strict-Transport-Security: max-age=31536000; "
        "includeSubDomains (after confirming all pages work over HTTPS)."),
    "csp": card(
        "Content-Security-Policy missing", "medium", A05,
        "A Content Security Policy limits where scripts and other resources "
        "may load from. Without it, any injected script runs unrestricted "
        "and can steal data or sessions.",
        "Add a Content-Security-Policy header that allows only the sources "
        "your site needs. Test it carefully before enforcing."),
    "xfo": card(
        "Clickjacking protection missing", "low", A05,
        "Another website can load your pages invisibly inside a frame and "
        "trick visitors into clicking buttons they cannot see.",
        "Send X-Frame-Options: DENY, or use CSP frame-ancestors 'none'."),
    "xcto": card(
        "X-Content-Type-Options missing", "low", A05,
        "Browsers may guess a file's type, which can cause an uploaded file "
        "to be run as a script.",
        "Send X-Content-Type-Options: nosniff."),
    "refpol": card(
        "Referrer-Policy missing", "low", A05,
        "Full page addresses, which may contain tokens or private details, "
        "can be passed to other websites when visitors click links.",
        "Send Referrer-Policy: strict-origin-when-cross-origin."),
    "permpol": card(
        "Permissions-Policy missing", "low", A05,
        "Without it, embedded content may be allowed to request browser "
        "features such as the camera, microphone or location.",
        "Send Permissions-Policy: camera=(), microphone=(), geolocation=() "
        "and allow only features you use."),
    "leak": card(
        "Server version information exposed", "low", A05,
        "Exact software versions help attackers look up known weaknesses "
        "for that specific version.",
        "Hide version details from the Server and X-Powered-By headers in "
        "your server or hosting settings."),
    "cors": card(
        "Wildcard CORS policy", "low", A05,
        "Any website can read this site's responses from a visitor's "
        "browser. This only matters if the responses contain private data.",
        "Allow only the specific origins you trust instead of *."),
    "cookie_secure": card(
        "Cookie missing the Secure flag", "medium", A02,
        "A cookie without Secure can be sent over an unencrypted connection, "
        "where an attacker on the network can capture it.",
        "Set the Secure attribute on every cookie."),
    "cookie_httponly": card(
        "Cookie missing the HttpOnly flag", "medium", A05,
        "A cookie without HttpOnly can be read by scripts on the page, so a "
        "single script-injection bug can leak a login session.",
        "Set HttpOnly on session and login cookies."),
    "cookie_samesite": card(
        "Cookie missing the SameSite attribute", "low", A01,
        "SameSite controls when browsers attach a cookie to requests that "
        "start on other sites, which helps stop cross-site request forgery.",
        "Set SameSite=Lax (or Strict) on cookies."),
}

# ----------------------------------------------------------------------------
# Exposed-file rules (paths where real sites often leak secrets)
# ----------------------------------------------------------------------------


def _not_html(content_type):
    return "html" not in content_type


def v_env(ct, body):
    return _not_html(ct) and re.search(
        rb"(?m)^[A-Za-z_][A-Za-z0-9_.]*\s*=\s*\S", body) is not None


def v_git_config(ct, body):
    return b"[core]" in body


def v_sql(ct, body):
    return _not_html(ct) and re.search(
        rb"(?i)(create table|insert into|drop table|mysql dump|"
        rb"postgresql database dump)", body) is not None


def v_zip(ct, body):
    return body.startswith(b"PK\x03\x04")


def v_php_source(ct, body):
    return b"<?php" in body


def v_htpasswd(ct, body):
    return re.search(
        rb"(?m)^[^\s:<>]+:(\$apr1\$|\$2[ayb]\$|\{SHA\}|[A-Za-z0-9./]{13}\s*$)",
        body) is not None


def v_phpinfo(ct, body):
    return b"phpinfo()" in body or b"PHP Version" in body


def v_ds_store(ct, body):
    return body.startswith(b"\x00\x00\x00\x01Bud1")


def v_server_status(ct, body):
    return b"Apache Server Status" in body


def file_rule(path, risk, title, attack, fix, validate):
    return {"path": path, "risk": risk, "title": title,
            "attack": attack, "fix": fix, "validate": validate}


FILE_RULES = (
    file_rule("/.env", "critical", "Environment file exposed",
              "These files hold passwords, database logins and API keys. "
              "Anyone who downloads it can log in to your services directly.",
              "Delete it from the public folder, block dotfiles in the "
              "server, and change every secret that was inside.", v_env),
    file_rule("/.git/config", "critical", "Git repository exposed",
              "Attackers can download your whole source code and history, "
              "then search it for passwords and weaknesses.",
              "Block access to the .git folder and never deploy it to the "
              "public folder.", v_git_config),
    file_rule("/backup.sql", "critical", "Database backup exposed",
              "A database dump can contain every user's details and "
              "password hashes.",
              "Remove it from the public folder immediately and treat the "
              "data as leaked.", v_sql),
    file_rule("/database.sql", "critical", "Database backup exposed",
              "A database dump can contain every user's details and "
              "password hashes.",
              "Remove it from the public folder immediately and treat the "
              "data as leaked.", v_sql),
    file_rule("/db.sql", "critical", "Database backup exposed",
              "A database dump can contain every user's details and "
              "password hashes.",
              "Remove it from the public folder immediately and treat the "
              "data as leaked.", v_sql),
    file_rule("/wp-config.php.bak", "critical",
              "WordPress configuration backup exposed",
              "The backup is served as plain text and contains the database "
              "name, username and password.",
              "Delete the backup from the public folder and change the "
              "database password.", v_php_source),
    file_rule("/backup.zip", "high", "Site backup archive exposed",
              "Backups hold full copies of your code or data, and attackers "
              "find them with simple guessing.",
              "Remove backups from the public folder and store them "
              "privately.", v_zip),
    file_rule("/config.php.bak", "high", "Configuration backup exposed",
              "Backup copies of configuration files are served as text and "
              "often contain credentials.",
              "Delete the backup from the public folder and rotate any "
              "credentials it contained.", v_php_source),
    file_rule("/.htpasswd", "high", "Password file exposed",
              "The file lists usernames and password hashes that attackers "
              "can try to crack offline.",
              "Move it outside the public folder and deny access to "
              "dotfiles.", v_htpasswd),
    file_rule("/phpinfo.php", "medium", "PHP info page exposed",
              "It reveals software versions, file paths and settings that "
              "help attackers plan targeted attacks.",
              "Delete the file from the live server.", v_phpinfo),
    file_rule("/server-status", "medium", "Apache status page exposed",
              "The page shows live requests, visitor addresses and server "
              "details.",
              "Restrict /server-status to localhost or disable it.",
              v_server_status),
    file_rule("/.DS_Store", "low", "macOS folder index file exposed",
              "The file lists the names of files and folders on the "
              "developer's machine, which can reveal hidden paths.",
              "Delete it and block dotfiles from being served.", v_ds_store),
)

# ----------------------------------------------------------------------------
# Port rules (risky services that should not face the internet)
# ----------------------------------------------------------------------------

PORT_RULES = {
    21: ("FTP", "high",
         "FTP sends passwords in plain text, so anyone on the network can "
         "read them, and attackers constantly guess FTP logins.",
         "Disable FTP, or use SFTP instead, and block port 21 in the "
         "firewall."),
    22: ("SSH", "low",
         "SSH is normal on a server, but it is attacked all day with "
         "password guessing from the internet.",
         "Use key-based login, disable password login, and limit access by "
         "IP address where possible."),
    23: ("Telnet", "critical",
         "Telnet has no encryption, so anyone can capture the login and take "
         "over the machine.",
         "Disable Telnet and use SSH."),
    445: ("SMB file sharing", "high",
          "SMB open to the internet has been used by ransomware and worms.",
          "Block port 445 from the internet and keep the system patched."),
    1433: ("Microsoft SQL Server", "high",
           "A database open to the internet can be attacked with password "
           "guessing and unpatched bugs.",
           "Close the port in the firewall and allow only your app server."),
    2375: ("Docker API (unencrypted)", "critical",
           "An open Docker API usually lets anyone start containers and take "
           "over the host.",
           "Never expose the Docker API. Close the port and use the local "
           "socket or an authenticated TLS endpoint."),
    3306: ("MySQL database", "high",
           "A database open to the internet can be attacked with password "
           "guessing and unpatched bugs.",
           "Close the port in the firewall and allow only your app server."),
    3389: ("Remote Desktop", "high",
           "Exposed Remote Desktop is a top target for password attacks and "
           "ransomware.",
           "Put it behind a VPN and require multi-factor login."),
    5432: ("PostgreSQL database", "high",
           "A database open to the internet can be attacked with password "
           "guessing and unpatched bugs.",
           "Close the port in the firewall and allow only your app server."),
    5900: ("VNC remote screen", "high",
           "VNC is often weakly protected, and an open session gives full "
           "control of the screen.",
           "Close the port, or tunnel VNC through SSH or a VPN."),
    6379: ("Redis", "high",
           "Redis often has no password by default, so anyone who connects "
           "can read or change data.",
           "Bind it to localhost only and set a strong password."),
    8080: ("Alternate web port", "low",
           "Test or admin tools are often left running here with weaker "
           "protection than the main site.",
           "Close it if unused, or protect it with a login and HTTPS."),
    9200: ("Elasticsearch", "high",
           "Open Elasticsearch servers without a password have leaked "
           "billions of records.",
           "Close the port and enable authentication."),
    11211: ("Memcached", "high",
            "An open Memcached server leaks cached data and can be abused "
            "to attack other sites.",
            "Bind it to localhost or block it in the firewall."),
    27017: ("MongoDB", "high",
            "Open MongoDB servers without a password have been wiped and "
            "held for ransom.",
            "Enable authentication and block the port from the internet."),
}

# Shared hosting platforms: their servers belong to the provider, so port
# results would describe the provider's machines and not the site owner's.
PLATFORM_SUFFIXES = {
    ".vercel.app": "Vercel", ".netlify.app": "Netlify",
    ".github.io": "GitHub Pages", ".onrender.com": "Render",
    ".pages.dev": "Cloudflare Pages", ".workers.dev": "Cloudflare Workers",
    ".herokuapp.com": "Heroku", ".web.app": "Firebase Hosting",
    ".firebaseapp.com": "Firebase Hosting",
    ".azurewebsites.net": "Azure App Service", ".fly.dev": "Fly.io",
    ".railway.app": "Railway", ".surge.sh": "Surge", ".glitch.me": "Glitch",
    ".replit.app": "Replit", ".repl.co": "Replit",
}
PLATFORM_HEADERS = (
    ("x-vercel-id", "Vercel"), ("x-nf-request-id", "Netlify"),
    ("x-github-request-id", "GitHub Pages"), ("rndr-id", "Render"),
    ("x-render-origin-server", "Render"), ("cf-ray", "Cloudflare"),
    ("x-amz-cf-id", "Amazon CloudFront"), ("x-azure-ref", "Azure Front Door"),
    ("fly-request-id", "Fly.io"),
)

# ----------------------------------------------------------------------------
# Small helpers
# ----------------------------------------------------------------------------


def utc_now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def client_ip():
    """Best-effort visitor address, used only for rate limiting and logs.

    On Render the request passes through Cloudflare, which sets
    CF-Connecting-IP. X-Forwarded-For is a fallback. Both can be forged by a
    client that bypasses the proxy, which is why a global limit also exists.
    """
    if ON_RENDER:
        candidates = [request.headers.get("CF-Connecting-IP", "")]
        candidates += request.headers.get("X-Forwarded-For", "").split(",")
        for value in candidates:
            try:
                return str(ipaddress.ip_address(value.strip()))
            except ValueError:
                continue
    return request.remote_addr or "unknown"


def log_event(action, host, result):
    logger.info("%s | client=%s | host=%s | result=%s",
                action, client_ip(), host or "-", result)


def rate_ok(rules):
    """rules = [(bucket, key, limit), ...]. All must pass; then all count."""
    now = time.time()
    with rate_lock:
        for bucket, key, limit in rules:
            name = bucket + ":" + key
            recent = [t for t in rate_hits.get(name, []) if now - t < RATE_WINDOW]
            rate_hits[name] = recent
            if len(recent) >= limit:
                return False
        for bucket, key, _limit in rules:
            rate_hits[bucket + ":" + key].append(now)
        if len(rate_hits) > 5000:
            for name in [n for n, v in rate_hits.items()
                         if not v or now - v[-1] >= RATE_WINDOW]:
                rate_hits.pop(name, None)
    return True


# ----------------------------------------------------------------------------
# Ownership database
# ----------------------------------------------------------------------------


def load_db():
    with db_lock:
        try:
            with open(DB_FILE, "r", encoding="utf-8") as handle:
                data = json.load(handle)
            return data if isinstance(data, dict) else {}
        except FileNotFoundError:
            return {}
        except (ValueError, OSError) as error:
            logger.error("Could not read ownership database: %s", error)
            return {}


def save_db(data):
    folder = os.path.dirname(os.path.abspath(DB_FILE))
    os.makedirs(folder, exist_ok=True)
    temp_path = None
    with db_lock:
        try:
            with tempfile.NamedTemporaryFile(
                    mode="w", encoding="utf-8", dir=folder,
                    delete=False) as temp_file:
                json.dump(data, temp_file, indent=2)
                temp_file.flush()
                os.fsync(temp_file.fileno())
                temp_path = temp_file.name
            os.replace(temp_path, DB_FILE)
        except OSError:
            if temp_path and os.path.exists(temp_path):
                try:
                    os.remove(temp_path)
                except OSError:
                    pass
            raise


# ----------------------------------------------------------------------------
# Host validation and the pinned target
# ----------------------------------------------------------------------------

HOST_PATTERN = re.compile(r"^[a-z0-9.-]+$")


def parse_host(value):
    """Return a clean lowercase hostname, or None if it is not acceptable."""
    if not isinstance(value, str):
        return None
    value = value.strip()
    if not value or len(value) > 2048:
        return None
    candidate = value if "://" in value else "https://" + value
    try:
        parsed = urlparse(candidate)
        if parsed.scheme.lower() not in ("http", "https"):
            return None
        if parsed.username or parsed.password:
            return None
        if parsed.port not in (None, 80, 443):
            return None
        host = parsed.hostname
        if not host:
            return None
        host = host.rstrip(".").encode("idna").decode("ascii").lower()
    except (ValueError, UnicodeError):
        return None
    if len(host) > 253 or not HOST_PATTERN.fullmatch(host):
        return None
    try:
        ipaddress.ip_address(host)
        return None                     # raw IP addresses are not accepted
    except ValueError:
        pass
    labels = host.split(".")
    if len(labels) < 2 or labels[-1].isdigit():
        return None
    for label in labels:
        if (not label or len(label) > 63 or label.startswith("-")
                or label.endswith("-")):
            return None
    return host


def resolve_public(host):
    """Resolve once. Return public IPs (IPv4 first) or None if any is not."""
    try:
        infos = socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)
    except (OSError, UnicodeError):
        return None
    addresses = []
    for info in infos:
        try:
            address = ipaddress.ip_address(info[4][0].split("%")[0])
        except ValueError:
            return None
        if not address.is_global:
            return None
        if str(address) not in addresses:
            addresses.append(str(address))
    addresses.sort(key=lambda a: ":" in a)      # IPv4 before IPv6
    return addresses or None


class Target:
    """One scan target. Every connection goes to self.ip, never to DNS again."""

    def __init__(self, host, ip, deadline):
        self.host = host
        self.ip = ip
        self.deadline = deadline

    @property
    def url_host(self):
        return "[" + self.ip + "]" if ":" in self.ip else self.ip

    def remaining(self):
        return max(0.0, self.deadline - time.time())


def build_target(host):
    ips = resolve_public(host)
    if not ips:
        return None
    return Target(host, ips[0], time.time() + SCAN_DEADLINE)


# ----------------------------------------------------------------------------
# Network helpers (all pinned to the resolved IP)
# ----------------------------------------------------------------------------


class PinnedAdapter(HTTPAdapter):
    """HTTPS to an IP address while sending the real hostname for SNI and
    checking the certificate against that hostname."""

    def __init__(self, hostname, *args, **kwargs):
        self._hostname = hostname
        super().__init__(*args, **kwargs)

    def init_poolmanager(self, connections, maxsize, block=False,
                         **pool_kwargs):
        pool_kwargs["server_hostname"] = self._hostname
        pool_kwargs["assert_hostname"] = self._hostname
        super().init_poolmanager(connections, maxsize, block=block,
                                 **pool_kwargs)


def http_get(target, path="/", scheme="https", sample=0):
    """One GET with no redirects. Returns status, headers, a small body
    sample and the raw Set-Cookie lines. Raises NET_ERRORS on failure."""
    session = requests.Session()
    session.trust_env = False
    session.headers.update({"User-Agent": USER_AGENT, "Accept": "*/*"})
    session.mount("https://", PinnedAdapter(target.host))
    response = None
    try:
        response = session.get(
            scheme + "://" + target.url_host + path,
            headers={"Host": target.host, "Connection": "close"},
            timeout=(CONNECT_TIMEOUT, READ_TIMEOUT),
            allow_redirects=False, stream=True, verify=TLS_VERIFY)
        headers = {k.lower(): v for k, v in response.headers.items()}
        body = b""
        if sample > 0:
            try:
                body = response.raw.read(sample, decode_content=True)
            except Exception:
                body = b""
        try:
            cookies = list(response.raw.headers.getlist("Set-Cookie"))
        except Exception:
            single = response.headers.get("Set-Cookie")
            cookies = [single] if single else []
        return {"status": response.status_code, "headers": headers,
                "body": body, "cookies": cookies}
    finally:
        if response is not None:
            try:
                response.close()
            except Exception:
                pass
        session.close()


def classify_error(error):
    if isinstance(error, requests.exceptions.SSLError):
        return "ssl"
    if isinstance(error, requests.exceptions.Timeout):
        return "timeout"
    if isinstance(error, requests.exceptions.ConnectionError):
        return "timeout" if "timed out" in str(error).lower() else "connection"
    return "error"


def probe_port(ip, port):
    """open / closed (refused) / filtered (no answer) - connect only."""
    try:
        with socket.create_connection((ip, port), timeout=PORT_TIMEOUT):
            return "open"
    except ConnectionRefusedError:
        return "closed"
    except OSError:
        return "filtered"


# ----------------------------------------------------------------------------
# Result helpers
# ----------------------------------------------------------------------------


def new_check(check_id, name, what):
    return {"id": check_id, "name": name, "what": what,
            "status": "inconclusive", "summary": "", "items": []}


def item(name, state, ok=None):
    return {"name": name, "state": state, "ok": ok}


def add_finding(findings, key, check_id, evidence, confidence="high",
                suffix="", **override):
    data = dict(CARDS[key]) if key else {}
    data.update(override)
    title = data["title"] + suffix
    if any(f["title"] == title for f in findings):
        return
    findings.append({
        "title": title, "risk": data["risk"], "owasp": data["owasp"],
        "attack": data["attack"], "fix": data["fix"],
        "evidence": str(evidence)[:500], "confidence": confidence,
        "check": check_id,
    })


def clean_text(value, limit=80):
    return re.sub(r"[^\x20-\x7e]", "?", str(value))[:limit]


def detect_platform(host, headers):
    for suffix, name in PLATFORM_SUFFIXES.items():
        if host.endswith(suffix):
            return name
    for header, name in PLATFORM_HEADERS:
        if headers and header in headers:
            return name
    if headers and "cloudflare" in headers.get("server", "").lower():
        return "Cloudflare"
    return None


# ----------------------------------------------------------------------------
# The checks. Each returns (check, findings, ...)
# ----------------------------------------------------------------------------


def check_http(target):
    check = new_check(
        "http", "HTTP to HTTPS redirect",
        "Visits the plain http:// address and checks whether visitors are "
        "sent on to the encrypted https:// version.")
    findings = []
    info = {"reachable": False}

    state = probe_port(target.ip, 80)
    if state == "closed":
        check["status"] = "passed"
        check["summary"] = ("Port 80 is closed, so there is no unencrypted "
                            "version of the site.")
        check["items"].append(item("Port 80", "closed", True))
        return check, findings, info
    if state != "open":
        check["summary"] = "Port 80 did not answer in time, so this could not be tested."
        check["items"].append(item("Port 80", "no answer", None))
        return check, findings, info

    try:
        page = http_get(target, "/", "http")
    except NET_ERRORS:
        check["summary"] = "The plain HTTP request failed, so this could not be tested."
        check["items"].append(item("http:// request", "failed", None))
        return check, findings, info

    info["reachable"] = True
    status = page["status"]
    location = page["headers"].get("location", "")
    redirects = (status in (301, 302, 303, 307, 308)
                 and location.lower().startswith("https://"))
    if redirects:
        check["status"] = "passed"
        check["summary"] = "Visitors using http:// are redirected to HTTPS."
        check["items"].append(item(
            "http:// request", "HTTP %d, redirects to %s" % (
                status, clean_text(location, 70)), True))
    else:
        check["status"] = "issues"
        check["summary"] = "The site answers on plain HTTP without redirecting to HTTPS."
        check["items"].append(item(
            "http:// request", "HTTP %d, no redirect to HTTPS" % status, False))
        add_finding(findings, "http_redirect", "http",
                    "A request to http://%s/ returned HTTP %d without a "
                    "redirect to an https:// address." % (target.host, status))
    return check, findings, info


def check_https(target, http_info):
    check = new_check(
        "https", "HTTPS connection",
        "Connects to the site over HTTPS and reads the home page response. "
        "The headers and cookies checks use this response.")
    findings = []
    try:
        page = http_get(target, "/", "https")
    except NET_ERRORS as error:
        kind = classify_error(error)
        if kind == "ssl":
            check["status"] = "issues"
            check["summary"] = ("The HTTPS connection failed certificate "
                                "validation. See the SSL certificate check.")
            check["items"].append(item("https:// request",
                                       "certificate validation failed", False))
        elif kind == "connection" and http_info.get("reachable"):
            check["status"] = "issues"
            check["summary"] = "The site works on HTTP but refuses HTTPS connections."
            check["items"].append(item("https:// request", "connection refused", False))
            add_finding(findings, "no_https", "https",
                        "HTTP answered, but connecting to https://%s/ was "
                        "refused." % target.host)
        else:
            check["summary"] = ("Could not connect over HTTPS (%s). The site "
                                "may be down." % kind)
            check["items"].append(item("https:// request", kind, None))
        return check, findings, None

    check["status"] = "passed"
    check["summary"] = "The site answered over HTTPS with status %d." % page["status"]
    check["items"].append(item("https:// request", "HTTP %d" % page["status"], True))
    return check, findings, page


def check_headers(page):
    check = new_check(
        "headers", "Security headers",
        "Reads the response headers of the home page and looks for the "
        "browser protections that every site should send.")
    findings = []
    if page is None:
        check["summary"] = "Needs a successful HTTPS response, which was not available."
        return check, findings
    headers = page["headers"]
    csp = headers.get("content-security-policy", "").strip()

    hsts = headers.get("strict-transport-security", "")
    match = re.search(r"max-age\s*=\s*(\d+)", hsts, re.I)
    hsts_ok = bool(match) and int(match.group(1)) > 0
    check["items"].append(item("Strict-Transport-Security",
                               "present" if hsts_ok else "missing", hsts_ok))
    if not hsts_ok:
        add_finding(findings, "hsts", "headers",
                    "The HTTPS response had no valid Strict-Transport-Security header.")

    check["items"].append(item("Content-Security-Policy",
                               "present" if csp else "missing", bool(csp)))
    if not csp:
        add_finding(findings, "csp", "headers",
                    "The HTTPS response had no Content-Security-Policy header.")

    framing_ok = ("x-frame-options" in headers
                  or "frame-ancestors" in csp.lower())
    check["items"].append(item("Clickjacking protection",
                               "present" if framing_ok else "missing", framing_ok))
    if not framing_ok:
        add_finding(findings, "xfo", "headers",
                    "Neither X-Frame-Options nor CSP frame-ancestors was sent.")

    nosniff = headers.get("x-content-type-options", "").strip().lower() == "nosniff"
    check["items"].append(item("X-Content-Type-Options",
                               "nosniff" if nosniff else "missing", nosniff))
    if not nosniff:
        add_finding(findings, "xcto", "headers",
                    "X-Content-Type-Options was missing or not set to nosniff.")

    referrer = "referrer-policy" in headers
    check["items"].append(item("Referrer-Policy",
                               "present" if referrer else "missing", referrer))
    if not referrer:
        add_finding(findings, "refpol", "headers",
                    "The HTTPS response had no Referrer-Policy header.")

    permissions = ("permissions-policy" in headers
                   or "feature-policy" in headers)
    check["items"].append(item("Permissions-Policy",
                               "present" if permissions else "missing", permissions))
    if not permissions:
        add_finding(findings, "permpol", "headers",
                    "The HTTPS response had no Permissions-Policy header.")

    powered = headers.get("x-powered-by", "")
    server = headers.get("server", "")
    banner = powered or server
    leaks = bool(banner) and re.search(r"\d", banner) is not None
    check["items"].append(item(
        "Server version banner",
        ("shows " + clean_text(banner, 50)) if leaks else "no version shown",
        not leaks))
    if leaks:
        label = "X-Powered-By" if powered else "Server"
        add_finding(findings, "leak", "headers",
                    "The %s header was: %s" % (label, clean_text(banner, 100)),
                    confidence="medium")

    wildcard = headers.get("access-control-allow-origin", "").strip() == "*"
    check["items"].append(item("CORS policy",
                               "allows any origin (*)" if wildcard else "not open to all",
                               not wildcard))
    if wildcard:
        add_finding(findings, "cors", "headers",
                    "Access-Control-Allow-Origin was exactly *. This alone "
                    "does not prove that private data is exposed.",
                    confidence="medium")

    passed = sum(1 for entry in check["items"] if entry["ok"])
    check["status"] = "issues" if findings else "passed"
    check["summary"] = "%d of %d header checks passed." % (passed, len(check["items"]))
    return check, findings


def parse_set_cookie(raw):
    parts = [p.strip() for p in raw.split(";")]
    name = parts[0].split("=", 1)[0].strip()
    attributes = {}
    for part in parts[1:]:
        key, _, value = part.partition("=")
        attributes[key.strip().lower()] = value.strip().lower()
    return clean_text(name, 50), attributes


def check_cookies(page):
    check = new_check(
        "cookies", "Cookies",
        "Looks at the cookies the home page sets and checks that each one "
        "carries the Secure, HttpOnly and SameSite protections.")
    findings = []
    if page is None:
        check["summary"] = "Needs a successful HTTPS response, which was not available."
        return check, findings
    seen = set()
    for raw in page["cookies"]:
        if not isinstance(raw, str) or not raw.strip():
            continue
        name, attrs = parse_set_cookie(raw)
        if not name or name in seen:
            continue
        seen.add(name)
        missing = []
        suffix = " (" + name + ")"
        if "secure" not in attrs:
            missing.append("Secure")
            add_finding(findings, "cookie_secure", "cookies",
                        "Cookie '%s' was set without the Secure flag." % name,
                        suffix=suffix)
        if "httponly" not in attrs:
            missing.append("HttpOnly")
            add_finding(findings, "cookie_httponly", "cookies",
                        "Cookie '%s' was set without the HttpOnly flag." % name,
                        confidence="medium", suffix=suffix)
        if "samesite" not in attrs:
            missing.append("SameSite")
            add_finding(findings, "cookie_samesite", "cookies",
                        "Cookie '%s' was set without a SameSite attribute." % name,
                        confidence="medium", suffix=suffix)
        check["items"].append(item(
            "Cookie " + name,
            "all protections set" if not missing else "missing " + ", ".join(missing),
            not missing))
    if not check["items"]:
        check["status"] = "passed"
        check["summary"] = "The home page did not set any cookies."
    else:
        check["status"] = "issues" if findings else "passed"
        check["summary"] = "%d cookie(s) checked." % len(check["items"])
    return check, findings


def check_certificate(target):
    check = new_check(
        "certificate", "SSL certificate",
        "Validates the certificate the way a browser does: trusted "
        "authority, matching domain name and expiry date.")
    findings = []
    context = ssl.create_default_context(cafile=TLS_CAFILE)
    try:
        with socket.create_connection((target.ip, 443),
                                      timeout=CONNECT_TIMEOUT) as raw:
            raw.settimeout(READ_TIMEOUT)
            with context.wrap_socket(raw, server_hostname=target.host) as tls:
                cert = tls.getpeercert()
                protocol = tls.version()
    except ssl.SSLCertVerificationError as error:
        code = getattr(error, "verify_code", 0)
        message = clean_text(getattr(error, "verify_message", "") or "certificate rejected", 120)
        if code == 10:
            key, sentence = "cert_expired", "The certificate has expired."
        elif code in (62, 64):
            key, sentence = "cert_mismatch", "The certificate does not match the domain."
        else:
            key, sentence = "cert_untrusted", "The certificate is not trusted."
        check["status"] = "issues"
        check["summary"] = sentence
        check["items"].append(item("Certificate validation", message, False))
        add_finding(findings, key, "certificate",
                    "Certificate validation failed: " + message)
        return check, findings
    except (ssl.SSLError, OSError):
        check["summary"] = "Could not complete a TLS connection to read the certificate."
        check["items"].append(item("TLS connection", "failed", None))
        return check, findings

    issuer = {k: v for rdn in cert.get("issuer", ()) for k, v in rdn}
    issuer_name = clean_text(issuer.get("organizationName")
                             or issuer.get("commonName") or "unknown", 60)
    try:
        days_left = int((ssl.cert_time_to_seconds(cert["notAfter"])
                         - time.time()) / 86400)
    except (KeyError, ValueError):
        days_left = None

    check["items"].append(item("Trusted and valid for this domain", "yes", True))
    check["items"].append(item("Issued by", issuer_name, True))
    if days_left is None:
        check["items"].append(item("Expiry date", "could not be read", None))
    else:
        soon = days_left < 14
        check["items"].append(item(
            "Expires in", "%d days" % days_left, not soon))
        if soon:
            add_finding(findings, "cert_soon", "certificate",
                        "The certificate expires in about %d days." % days_left)
    check["items"].append(item("Negotiated protocol",
                               clean_text(protocol or "unknown", 20), True))
    check["status"] = "issues" if findings else "passed"
    check["summary"] = ("The certificate is valid, issued by %s." % issuer_name
                        if not findings else
                        "The certificate is valid but expires soon.")
    return check, findings


TLS_VERSIONS = (("TLS 1.0", "TLSv1", True), ("TLS 1.1", "TLSv1_1", True),
                ("TLS 1.2", "TLSv1_2", False), ("TLS 1.3", "TLSv1_3", False))


def tls_probe(target, version_name):
    """accepted / refused / untestable / error for ONE protocol version."""
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", DeprecationWarning)
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            version = getattr(ssl.TLSVersion, version_name)
            context.minimum_version = version
            context.maximum_version = version
            if version_name in ("TLSv1", "TLSv1_1"):
                context.set_ciphers("ALL:@SECLEVEL=0")
    except (AttributeError, ValueError, ssl.SSLError):
        return "untestable"
    try:
        with socket.create_connection((target.ip, 443),
                                      timeout=CONNECT_TIMEOUT) as raw:
            raw.settimeout(READ_TIMEOUT)
            with context.wrap_socket(raw, server_hostname=target.host):
                return "accepted"
    except ssl.SSLError as error:
        reason = getattr(error, "reason", "") or ""
        if reason in ("NO_PROTOCOLS_AVAILABLE", "NO_CIPHERS_AVAILABLE"):
            return "untestable"
        return "refused"
    except OSError:
        return "error"


def check_tls(target):
    check = new_check(
        "tls", "Encryption protocols",
        "Tries a separate connection with each TLS version to see which ones "
        "the server accepts. Old versions can only be tested if this "
        "scanner's own software still allows them.")
    findings = []
    with ThreadPoolExecutor(max_workers=4) as pool:
        futures = [pool.submit(tls_probe, target, code)
                   for _name, code, _old in TLS_VERSIONS]
        results = [future.result() for future in futures]
    outcome = {name: result for (name, _c, _o), result in zip(TLS_VERSIONS, results)}

    old_accepted = []
    for (name, _code, old), result in zip(TLS_VERSIONS, results):
        if result == "accepted":
            if old:
                old_accepted.append(name)
            check["items"].append(item(
                name, "accepted (outdated)" if old else "accepted", not old))
        elif result == "refused":
            check["items"].append(item(
                name, "not accepted", True if old else None))
        elif result == "untestable":
            check["items"].append(item(name, "could not be tested from this server", None))
        else:
            check["items"].append(item(name, "connection error", None))

    if old_accepted:
        add_finding(findings, "tls_old", "tls",
                    "The server completed a handshake using " + " and ".join(old_accepted) + ".")
    if outcome["TLS 1.2"] == "refused" and outcome["TLS 1.3"] == "refused":
        add_finding(findings, "tls_modern", "tls",
                    "Both a TLS 1.2 and a TLS 1.3 handshake were refused.",
                    confidence="medium")

    if all(r in ("untestable", "error") for r in results):
        check["summary"] = "No TLS version could be tested."
    else:
        check["status"] = "issues" if findings else "passed"
        check["summary"] = ("Outdated TLS versions are accepted." if old_accepted
                            else "No outdated TLS versions were accepted.")
    return check, findings


def check_files(target):
    check = new_check(
        "files", "Exposed files",
        "Requests %d well-known paths where sites often leak secrets (such "
        "as .env, .git and backups) and checks whether a real sensitive file "
        "is served. File contents are never stored or shown." % len(FILE_RULES))
    findings = []
    try:
        baseline = http_get(target, "/vulnscan-" + secrets.token_hex(6),
                            "https", sample=SAMPLE_BYTES)
        base_body = baseline["body"] if baseline["status"] == 200 else None
    except NET_ERRORS:
        base_body = None

    def probe(rule):
        try:
            page = http_get(target, rule["path"], "https", sample=SAMPLE_BYTES)
        except NET_ERRORS:
            return rule, "error"
        status = page["status"]
        content_type = page["headers"].get("content-type", "").lower()
        if status == 200:
            if base_body is not None and page["body"] == base_body:
                return rule, "not_sensitive"
            if rule["validate"](content_type, page["body"]):
                return rule, "exposed"
            return rule, "not_sensitive"
        if status in (401, 403):
            return rule, "protected"
        if status in (404, 410):
            return rule, "not_found"
        if 300 <= status < 400:
            return rule, "redirect"
        return rule, "error"

    with ThreadPoolExecutor(max_workers=4) as pool:
        results = list(pool.map(probe, FILE_RULES))

    labels = {
        "exposed": ("EXPOSED", False),
        "protected": ("protected (access denied)", True),
        "not_found": ("not found", True),
        "not_sensitive": ("returns a normal page, not the file", True),
        "redirect": ("redirects elsewhere", True),
        "error": ("could not be checked", None),
    }
    errors = 0
    for rule, state in results:
        label, ok = labels[state]
        check["items"].append(item(rule["path"], label, ok))
        if state == "error":
            errors += 1
        if state == "exposed":
            add_finding(
                findings, None, "files",
                "A request to %s returned HTTP 200 and the content matched "
                "that file type. The content was not stored or shown." % rule["path"],
                confidence="medium", suffix=" (" + rule["path"] + ")",
                title=rule["title"], risk=rule["risk"], owasp=A05,
                attack=rule["attack"], fix=rule["fix"])
    if errors == len(results):
        check["summary"] = "None of the paths could be checked."
    else:
        check["status"] = "issues" if findings else "passed"
        check["summary"] = ("%d exposed file(s) found." % len(findings) if findings
                            else "No sensitive files were served.")
        if errors:
            check["summary"] += " %d path(s) could not be checked." % errors
    return check, findings


def check_ports(target, platform):
    check = new_check(
        "ports", "Open ports",
        "Tries to connect to %d ports that should not face the internet "
        "(databases, remote access, file sharing). It only connects and "
        "disconnects; nothing is sent." % len(PORT_RULES))
    findings = []
    if platform:
        check["status"] = "skipped"
        check["summary"] = ("Skipped: the site is hosted on %s. Those servers "
                            "belong to the provider and are shared, so port "
                            "results would not describe your own server." % platform)
        return check, findings

    ports = sorted(PORT_RULES)
    with ThreadPoolExecutor(max_workers=8) as pool:
        states = list(pool.map(lambda port: probe_port(target.ip, port), ports))

    open_count = 0
    for port, state in zip(ports, states):
        service, risk, attack, fix = PORT_RULES[port]
        name = "%d %s" % (port, service)
        if state == "open":
            open_count += 1
            check["items"].append(item(name, "OPEN", False))
            findings.append({
                "title": "Port %d open (%s)" % (port, service),
                "risk": risk, "owasp": A05, "attack": attack, "fix": fix,
                "evidence": "A TCP connection to port %d on %s was accepted." % (port, target.ip),
                "confidence": "high", "check": "ports"})
        elif state == "closed":
            check["items"].append(item(name, "closed", True))
        else:
            check["items"].append(item(name, "filtered (no answer)", True))
    check["status"] = "issues" if open_count else "passed"
    check["summary"] = ("%d risky port(s) open out of %d tested." % (open_count, len(ports))
                        if open_count else
                        "None of the %d risky ports accepted a connection." % len(ports))
    return check, findings


# ----------------------------------------------------------------------------
# Scan orchestration
# ----------------------------------------------------------------------------

CHECK_ORDER = ("http", "https", "certificate", "tls", "headers", "cookies",
               "files", "ports")
CHECK_NAMES = {
    "http": "HTTP to HTTPS redirect", "https": "HTTPS connection",
    "certificate": "SSL certificate", "tls": "Encryption protocols",
    "headers": "Security headers", "cookies": "Cookies",
    "files": "Exposed files", "ports": "Open ports",
}


def failed_check(check_id):
    check = new_check(check_id, CHECK_NAMES[check_id], "")
    check["summary"] = "This check stopped because of an internal error or ran out of time."
    return check


def run_scan(target):
    started = time.time()
    findings = []
    checks = {}

    def keep(check_id, outcome):
        check, found = outcome[0], outcome[1]
        checks[check_id] = check
        findings.extend(found)

    try:
        http_check, http_found, http_info = check_http(target)
        keep("http", (http_check, http_found))
    except Exception:
        logger.exception("http check crashed")
        checks["http"] = failed_check("http")
        http_info = {"reachable": False}

    page = None
    try:
        https_check, https_found, page = check_https(target, http_info)
        keep("https", (https_check, https_found))
    except Exception:
        logger.exception("https check crashed")
        checks["https"] = failed_check("https")

    for check_id, function in (("headers", check_headers), ("cookies", check_cookies)):
        try:
            keep(check_id, function(page))
        except Exception:
            logger.exception("%s check crashed", check_id)
            checks[check_id] = failed_check(check_id)

    platform = detect_platform(target.host, page["headers"] if page else None)
    jobs = {}
    pool = ThreadPoolExecutor(max_workers=4)
    try:
        jobs["certificate"] = pool.submit(check_certificate, target)
        jobs["tls"] = pool.submit(check_tls, target)
        jobs["files"] = pool.submit(check_files, target)
        jobs["ports"] = pool.submit(check_ports, target, platform)
        for check_id, future in jobs.items():
            try:
                keep(check_id, future.result(timeout=max(1.0, target.remaining())))
            except Exception:
                logger.exception("%s check failed", check_id)
                checks[check_id] = failed_check(check_id)
    finally:
        pool.shutdown(wait=False)

    ordered = [checks[c] for c in CHECK_ORDER if c in checks]
    findings.sort(key=lambda f: RISK_ORDER.get(f["risk"], 9))
    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for f in findings:
        counts[f["risk"]] = counts.get(f["risk"], 0) + 1
    score = max(0, 100 - sum(PENALTY.get(f["risk"], 0) for f in findings))

    considered = [c for c in ordered if c["status"] != "skipped"]
    done = [c for c in considered if c["status"] in ("passed", "issues")]
    if considered and len(done) == len(considered):
        status = "completed"
    elif not done:
        status = "inconclusive"
    else:
        status = "partial"

    return {
        "target": target.host, "ip": target.ip, "score": score,
        "status": status, "completed_checks": len(done),
        "total_checks": len(considered), "issues": len(findings),
        "counts": counts, "checks": ordered, "findings": findings,
        "scanned_at": utc_now(),
        "duration_seconds": round(time.time() - started, 1),
        "version": VERSION,
    }


# ----------------------------------------------------------------------------
# Ownership proof
# ----------------------------------------------------------------------------


def proof_matches(target, token):
    """True if https://host/vulnscan-verify.txt (fetched from the pinned IP)
    contains exactly the token."""
    try:
        page = http_get(target, VERIFY_PATH, "https", sample=2048)
    except NET_ERRORS:
        return False
    if page["status"] != 200:
        return False
    body = page["body"].decode("utf-8", "replace").strip()
    return secrets.compare_digest(body.encode("utf-8"), str(token).encode("utf-8"))


def host_from_request(parameter="url"):
    return parse_host(request.args.get(parameter, ""))


BAD_HOST = {"error": "Enter a valid website address, for example yoursite.com."}
UNRESOLVED = {"error": "That address does not point to a public website. "
                       "Check the spelling and try again."}
NOT_VERIFIED = {"error": "Ownership of this site has not been verified, or the "
                         "verification file is no longer in place."}

# ----------------------------------------------------------------------------
# Routes
# ----------------------------------------------------------------------------


@app.route("/")
def home():
    return send_from_directory(STATIC_DIR, "index.html")


@app.route("/health")
def health():
    return jsonify({"status": "ok", "app": "VulnScan", "version": VERSION})


@app.route("/manifest.webmanifest")
def web_manifest():
    return send_from_directory(STATIC_DIR, "manifest.webmanifest",
                               mimetype="application/manifest+json")


@app.route("/sw.js")
def service_worker():
    response = send_from_directory(STATIC_DIR, "sw.js",
                                   mimetype="application/javascript")
    response.headers["Cache-Control"] = "no-cache"
    return response


@app.route("/.well-known/assetlinks.json")
def asset_links():
    """Digital Asset Links for the Android app (set ASSETLINKS_JSON on Render)."""
    raw = os.environ.get("ASSETLINKS_JSON", "").strip()
    try:
        return jsonify(json.loads(raw))
    except ValueError:
        return jsonify({"error": "Not found."}), 404


@app.route(VERIFY_PATH)
def own_verification_file():
    """Lets VulnScan prove ownership of its own address (self-scan)."""
    own = os.environ.get("RENDER_EXTERNAL_HOSTNAME", "").lower()
    asked = request.host.split(":", 1)[0].lower()
    if own and asked == own:
        record = load_db().get(own)
        if isinstance(record, dict) and record.get("token"):
            return record["token"], 200, {"Content-Type": "text/plain; charset=utf-8"}
    return "Not found", 404, {"Content-Type": "text/plain; charset=utf-8"}


@app.route("/verify/start")
def verify_start():
    host = host_from_request()
    if not host:
        return jsonify(BAD_HOST), 400
    if not resolve_public(host):
        return jsonify(UNRESOLVED), 400
    if not rate_ok([("verify", client_ip(), MAX_VERIFY_PER_HOUR)]):
        return jsonify({"error": "Too many verification requests. Try again later."}), 429
    with db_lock:
        database = load_db()
        record = database.get(host)
        if not isinstance(record, dict) or not record.get("token"):
            if len(database) >= MAX_RECORDS:
                return jsonify({"error": "Verification storage is full. Try again later."}), 503
            record = {"token": secrets.token_urlsafe(24), "created_at": utc_now()}
            database[host] = record
            try:
                save_db(database)
            except OSError:
                logger.exception("Could not save the ownership record")
                return jsonify({"error": "Verification storage is unavailable."}), 500
    log_event("verify_start", host, "token-issued")
    return jsonify({
        "target": host, "token": record["token"], "file": VERIFY_PATH.lstrip("/"),
        "do_this": "Create a file named vulnscan-verify.txt in the root of your "
                   "site containing only the token, publish it, then check it."})


@app.route("/verify/check")
def verify_check():
    host = host_from_request()
    if not host:
        return jsonify(BAD_HOST), 400
    if not rate_ok([("verify", client_ip(), MAX_VERIFY_PER_HOUR)]):
        return jsonify({"error": "Too many verification requests. Try again later."}), 429
    record = load_db().get(host)
    if not isinstance(record, dict) or not record.get("token"):
        return jsonify({"error": "Start verification first."}), 400
    target = build_target(host)
    if target is None:
        return jsonify(UNRESOLVED), 400
    if proof_matches(target, record["token"]):
        with db_lock:
            database = load_db()
            if host in database:
                database[host]["verified_at"] = utc_now()
                try:
                    save_db(database)
                except OSError:
                    logger.exception("Could not save verification time")
        log_event("verify_check", host, "verified")
        return jsonify({"target": host, "verified": True})
    log_event("verify_check", host, "not-verified")
    return jsonify({
        "target": host, "verified": False,
        "hint": "The file was not found or its content did not match. Check the "
                "exact file name and code, publish the change, wait a minute and "
                "try again."}), 403


@app.route("/scan")
def scan():
    host = host_from_request()
    if not host:
        return jsonify(BAD_HOST), 400
    record = load_db().get(host)
    if not isinstance(record, dict) or not record.get("token"):
        log_event("scan", host, "blocked-no-record")
        return jsonify(dict(NOT_VERIFIED, next="/verify/start?url=" + host)), 403
    if not rate_ok([("verify", client_ip(), MAX_VERIFY_PER_HOUR)]):
        return jsonify({"error": "Too many requests. Try again later."}), 429
    target = build_target(host)
    if target is None:
        return jsonify(UNRESOLVED), 400
    if not proof_matches(target, record["token"]):
        log_event("scan", host, "blocked-proof-missing")
        return jsonify(dict(NOT_VERIFIED, next="/verify/start?url=" + host)), 403
    if not rate_ok([("scan", client_ip(), MAX_SCANS_PER_HOUR),
                    ("scan", "__all__", MAX_GLOBAL_SCANS_PER_HOUR)]):
        log_event("scan", host, "blocked-rate-limit")
        return jsonify({"error": "Scan limit reached. Try again later."}), 429
    if not scan_slots.acquire(blocking=False):
        return jsonify({"error": "The scanner is busy. Try again in a minute."}), 503
    try:
        target.deadline = time.time() + SCAN_DEADLINE
        result = run_scan(target)
    except Exception:
        logger.exception("scan crashed")
        return jsonify({"error": "The scan failed unexpectedly. Try again."}), 500
    finally:
        scan_slots.release()
    log_event("scan", host, "status=%s score=%s issues=%s" % (
        result["status"], result["score"], result["issues"]))
    return jsonify(result)


# ----------------------------------------------------------------------------
# Errors and security headers
# ----------------------------------------------------------------------------


@app.errorhandler(404)
def not_found(_error):
    return jsonify({"error": "Not found."}), 404


@app.errorhandler(405)
def method_not_allowed(_error):
    return jsonify({"error": "Method not allowed."}), 405


@app.errorhandler(413)
def too_large(_error):
    return jsonify({"error": "Request too large."}), 413


@app.errorhandler(500)
def server_error(error):
    logger.error("Unhandled error: %s", error)
    return jsonify({"error": "Internal server error."}), 500


@app.after_request
def security_headers(response):
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; script-src 'self'; "
        "style-src 'self' https://fonts.googleapis.com; "
        "font-src https://fonts.gstatic.com; img-src 'self' data:; "
        "connect-src 'self'; frame-ancestors 'none'; "
        "base-uri 'self'; form-action 'self'")
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    if request.is_secure or request.headers.get("X-Forwarded-Proto") == "https":
        response.headers["Strict-Transport-Security"] = "max-age=31536000"
    if request.path.startswith(("/scan", "/verify")):
        response.headers["Cache-Control"] = "no-store"
    return response


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=int(os.environ.get("PORT", 5000)), debug=False)
