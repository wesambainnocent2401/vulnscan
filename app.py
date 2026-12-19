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
from datetime import datetime, timezone
from http.cookies import SimpleCookie
from urllib.parse import urlparse

import requests
from flask import Flask, jsonify, request
from werkzeug.middleware.proxy_fix import ProxyFix


# ------------------------------------------------------------
# VulnScan
# Low-impact defensive checks for verified public websites.
# ------------------------------------------------------------

app = Flask(__name__, static_folder="static")
app.config["JSON_SORT_KEYS"] = False
app.config["MAX_CONTENT_LENGTH"] = 1024 * 1024

if os.environ.get("RENDER"):
    # Render sits behind one trusted proxy. Review this if the hosting setup changes.
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)

USER_AGENT = "VulnScan-Student/3.0 (authorized defensive checks)"
CONNECT_TIMEOUT = 5
READ_TIMEOUT = 8
REQUEST_TIMEOUT = (CONNECT_TIMEOUT, READ_TIMEOUT)
RATE_WINDOW = 3600
MAX_SCANS_PER_HOUR = 5
MAX_GLOBAL_SCANS_PER_HOUR = 60
MAX_FILE_CHECKS = 10
MAX_RESPONSE_SAMPLE = 512

DB_FILE = os.environ.get("VULNSCAN_DB", "verify.json")
LOG_FILE = os.environ.get("VULNSCAN_LOG", "scan_log.txt")

PENALTY = {"critical": 25, "high": 15, "medium": 8, "low": 3}
ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}

CARDS = {
    "hsts": {
        "title": "HSTS header missing",
        "risk": "medium",
        "attack": "Without HSTS, browsers may accept an unencrypted connection before learning the site's HTTPS policy.",
        "fix": "After confirming HTTPS works across the whole site, add Strict-Transport-Security with an appropriate max-age.",
    },
    "csp": {
        "title": "Content-Security-Policy missing",
        "risk": "medium",
        "attack": "A Content Security Policy can reduce the impact of some content-injection problems by restricting where browser resources may load from.",
        "fix": "Create and test a Content-Security-Policy that permits only the resources your application needs.",
    },
    "xfo": {
        "title": "Clickjacking protection missing",
        "risk": "low",
        "attack": "Without framing restrictions, another website may be able to embed pages in a frame and attempt deceptive interface interactions.",
        "fix": "Use CSP frame-ancestors. X-Frame-Options can also be retained for older browser compatibility.",
    },
    "xcto": {
        "title": "X-Content-Type-Options missing",
        "risk": "low",
        "attack": "Without nosniff, some browsers may interpret certain responses differently from the declared content type.",
        "fix": "Add X-Content-Type-Options: nosniff.",
    },
    "refpol": {
        "title": "Referrer-Policy missing",
        "risk": "low",
        "attack": "A permissive referrer policy can disclose URL information to other websites when visitors follow links.",
        "fix": "Set Referrer-Policy: strict-origin-when-cross-origin, or a stricter policy appropriate to the site.",
    },
    "leak": {
        "title": "Server technology information disclosed",
        "risk": "low",
        "attack": "Detailed server banners can help someone identify software versions and research relevant weaknesses.",
        "fix": "Remove unnecessary version details from Server and X-Powered-By response headers.",
    },
    "cookie_secure": {
        "title": "Cookie missing Secure flag",
        "risk": "medium",
        "attack": "A cookie without Secure may be sent over an unencrypted HTTP connection.",
        "fix": "Set the Secure attribute on cookies that should only travel over HTTPS.",
    },
    "cookie_httponly": {
        "title": "Cookie missing HttpOnly flag",
        "risk": "medium",
        "attack": "A cookie without HttpOnly may be readable by page scripts, increasing the impact of a successful script-injection issue.",
        "fix": "Set HttpOnly on session cookies that do not need JavaScript access.",
    },
    "cookie_samesite": {
        "title": "Cookie missing SameSite attribute",
        "risk": "low",
        "attack": "SameSite helps control when browsers attach cookies to cross-site requests.",
        "fix": "Set SameSite=Lax or Strict where compatible with the application's login and navigation flows.",
    },
    "cors": {
        "title": "Wildcard CORS origin observed",
        "risk": "low",
        "attack": "A wildcard Access-Control-Allow-Origin permits browser scripts from any origin to read responses that do not require credentials. This alone does not prove exposure of private data.",
        "fix": "If cross-origin access is needed, allow only the specific trusted origins required by the application.",
    },
    "http_redirect": {
        "title": "HTTP does not redirect to HTTPS",
        "risk": "high",
        "attack": "Visitors who use an HTTP address may initially connect without transport encryption.",
        "fix": "Configure the web server or hosting platform to redirect HTTP requests to HTTPS.",
    },
    "tls_old": {
        "title": "Outdated TLS protocol supported",
        "risk": "high",
        "attack": "Legacy TLS protocols have known security weaknesses and should not be enabled for modern public websites.",
        "fix": "Disable TLS 1.0 and TLS 1.1. Prefer TLS 1.2 and TLS 1.3.",
    },
    "tls_modern": {
        "title": "Modern TLS protocol unavailable",
        "risk": "medium",
        "attack": "A server that does not support modern TLS versions may have weaker compatibility and security options.",
        "fix": "Enable TLS 1.2 and, where supported, TLS 1.3.",
    },
    "exposed_file": {
        "title": "Potentially sensitive file publicly accessible",
        "risk": "high",
        "attack": "A publicly accessible configuration, source-control, or backup file may disclose information that should remain private.",
        "fix": "Remove the file from the public web root or deny public access at the web-server or hosting layer.",
    },
}

# Deliberately limited to common, well-known sensitive file locations.
# VulnScan checks status and a tiny response sample only; it never returns file content.
SENSITIVE_PATHS = (
    "/.env",
    "/.git/config",
    "/backup.zip",
    "/backup.sql",
    "/database.sql",
    "/db.sql",
    "/config.php.bak",
    "/wp-config.php.bak",
    "/.DS_Store",
    "/phpinfo.php",
)


# ------------------------------------------------------------
# Logging and shared state
# ------------------------------------------------------------

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
logger = logging.getLogger("vulnscan")
db_lock = threading.RLock()
rate_lock = threading.RLock()
rate_hits = {}


def client_ip():
    return request.remote_addr or "unknown"


def log_event(action, host, result):
    logger.info("%s | client=%s | host=%s | result=%s",
                action, client_ip(), host or "-", result)


# ------------------------------------------------------------
# Verification database
# ------------------------------------------------------------

def load_db():
    with db_lock:
        try:
            with open(DB_FILE, "r", encoding="utf-8") as file:
                data = json.load(file)
            return data if isinstance(data, dict) else {}
        except FileNotFoundError:
            return {}
        except (json.JSONDecodeError, OSError) as error:
            logger.error("Could not read verification database: %s", error)
            return {}


def save_db(data):
    folder = os.path.dirname(os.path.abspath(DB_FILE))
    os.makedirs(folder, exist_ok=True)
    temp_path = None

    with db_lock:
        try:
            with tempfile.NamedTemporaryFile(
                mode="w", encoding="utf-8", dir=folder, delete=False
            ) as temp_file:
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


def is_verified(host):
    record = load_db().get(host, {})
    return isinstance(record, dict) and record.get("verified") is True


# ------------------------------------------------------------
# URL and DNS validation
# ------------------------------------------------------------

HOST_PATTERN = re.compile(r"^[a-z0-9.-]+$")


def parse_host(value):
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
        if len(host) > 253 or not HOST_PATTERN.fullmatch(host):
            return None
        labels = host.split(".")
        if len(labels) < 2 or any(
            not label or len(label) > 63 or label.startswith("-") or label.endswith("-")
            for label in labels
        ):
            return None
        if ".." in host:
            return None
        return host
    except (ValueError, UnicodeError):
        return None


def public_host(host):
    """Reject DNS names resolving to private or otherwise non-global addresses."""
    try:
        results = socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)
    except (socket.gaierror, OSError):
        return False

    addresses = set()
    for result in results:
        try:
            address = ipaddress.ip_address(result[4][0].split("%")[0])
        except ValueError:
            return False
        if not address.is_global:
            return False
        addresses.add(str(address))
    return bool(addresses)


def clean_host(parameter="url"):
    host = parse_host(request.args.get(parameter, ""))
    if not host or not public_host(host):
        return None
    return host


# ------------------------------------------------------------
# Rate limiting
# ------------------------------------------------------------

def rate_limited():
    now = time.time()
    ip_key = client_ip()
    limits = ((ip_key, MAX_SCANS_PER_HOUR),
              ("__all__", MAX_GLOBAL_SCANS_PER_HOUR))

    with rate_lock:
        for key, limit in limits:
            recent = [stamp for stamp in rate_hits.get(key, [])
                      if now - stamp < RATE_WINDOW]
            rate_hits[key] = recent
            if len(recent) >= limit:
                return True
        for key, _limit in limits:
            rate_hits.setdefault(key, []).append(now)
    return False


# ------------------------------------------------------------
# HTTP helpers
# ------------------------------------------------------------

def new_session():
    session = requests.Session()
    session.headers.update({
        "User-Agent": USER_AGENT,
        "Accept": "text/html,application/xhtml+xml,*/*;q=0.5",
    })
    session.trust_env = False
    return session


def request_once(session, url, method="GET"):
    # Validate the destination immediately before each outbound request.
    # A production public scanner should additionally pin DNS results at
    # connection time or use a controlled outbound proxy to prevent rebinding.
    parsed = urlparse(url)
    host = parsed.hostname
    if not host or not public_host(host):
        raise requests.exceptions.InvalidURL("Target did not resolve to a public address.")

    return session.request(
        method,
        url,
        timeout=REQUEST_TIMEOUT,
        allow_redirects=False,
        stream=True,
        verify=True,
        headers={"Connection": "close"},
    )


def safe_close(response):
    if response is not None:
        try:
            response.close()
        except Exception:
            pass


def get_response_headers(host, scheme="https"):
    session = new_session()
    response = None
    try:
        response = request_once(session, scheme + "://" + host + "/", method="GET")
        return {
            "ok": True,
            "status": response.status_code,
            "headers": {key.lower(): value for key, value in response.headers.items()},
            "response": response,
            "error": None,
        }
    except requests.exceptions.SSLError:
        return {"ok": False, "status": None, "headers": {}, "response": None, "error": "ssl"}
    except requests.exceptions.Timeout:
        return {"ok": False, "status": None, "headers": {}, "response": None, "error": "timeout"}
    except requests.exceptions.RequestException:
        return {"ok": False, "status": None, "headers": {}, "response": None, "error": "request"}
    finally:
        # The response is returned to the caller and closed there.
        session.close()


# ------------------------------------------------------------
# Findings
# ------------------------------------------------------------

def add_finding(findings, key, evidence, confidence="high", extra=""):
    card = CARDS[key]
    title = card["title"] + extra
    if any(item["title"] == title for item in findings):
        return
    findings.append({
        "title": title,
        "risk": card["risk"],
        "attack": card["attack"],
        "fix": card["fix"],
        "evidence": str(evidence)[:500],
        "confidence": confidence,
        "owasp": "Security Misconfiguration",
    })


def add_custom_finding(findings, title, risk, attack, fix, evidence,
                       confidence="high", owasp="Security Misconfiguration"):
    if any(item["title"] == title for item in findings):
        return
    findings.append({
        "title": title,
        "risk": risk,
        "attack": attack,
        "fix": fix,
        "evidence": str(evidence)[:500],
        "confidence": confidence,
        "owasp": owasp,
    })


def finish(findings):
    findings.sort(key=lambda item: ORDER.get(item.get("risk"), 99))
    score = 100 - sum(PENALTY.get(item.get("risk"), 0) for item in findings)
    return max(0, min(100, score))


def check_security_headers(headers, findings):
    if "strict-transport-security" not in headers:
        add_finding(findings, "hsts",
                    "The HTTPS response did not include Strict-Transport-Security.")
    if not headers.get("content-security-policy", "").strip():
        add_finding(findings, "csp",
                    "The HTTPS response did not include Content-Security-Policy.")

    csp = headers.get("content-security-policy", "").lower()
    if "x-frame-options" not in headers and "frame-ancestors" not in csp:
        add_finding(findings, "xfo",
                    "Neither X-Frame-Options nor CSP frame-ancestors was observed.")
    if headers.get("x-content-type-options", "").lower().strip() != "nosniff":
        add_finding(findings, "xcto",
                    "X-Content-Type-Options was missing or was not set to nosniff.")
    if "referrer-policy" not in headers:
        add_finding(findings, "refpol",
                    "The HTTPS response did not include Referrer-Policy.")

    server = headers.get("server", "")
    powered_by = headers.get("x-powered-by", "")
    banner = powered_by or server
    if banner and re.search(r"\d", banner):
        label = "X-Powered-By" if powered_by else "Server"
        add_finding(findings, "leak",
                    "Observed response header: " + label + " = " + banner[:120],
                    confidence="medium")

    if headers.get("access-control-allow-origin", "").strip() == "*":
        add_finding(findings, "cors",
                    "Access-Control-Allow-Origin was exactly '*'. This does not by itself prove private-data exposure.")


def check_cookies(response, findings):
    if response is None:
        return
    try:
        raw_headers = response.raw.headers
        cookie_headers = raw_headers.getlist("Set-Cookie")
    except (AttributeError, TypeError):
        cookie_headers = []

    for raw_cookie in cookie_headers:
        if not isinstance(raw_cookie, str):
            continue
        parsed = SimpleCookie()
        try:
            parsed.load(raw_cookie)
        except Exception:
            continue
        for cookie_name, morsel in parsed.items():
            attributes = raw_cookie.lower().split(";")[1:]
            attributes = [part.strip() for part in attributes]
            suffix = " (" + cookie_name[:50] + ")"
            if not morsel["secure"]:
                add_finding(findings, "cookie_secure",
                            "Cookie '" + cookie_name[:50] + "' was set without Secure.",
                            extra=suffix)
            if not morsel["httponly"]:
                add_finding(findings, "cookie_httponly",
                            "Cookie '" + cookie_name[:50] + "' was set without HttpOnly.",
                            extra=suffix)
            if not morsel["samesite"]:
                add_finding(findings, "cookie_samesite",
                            "Cookie '" + cookie_name[:50] + "' was set without SameSite.",
                            confidence="medium", extra=suffix)


# ------------------------------------------------------------
# TLS protocol checks
# ------------------------------------------------------------

def tls_handshake(host, version):
    """Attempt one TLS handshake; no application data is sent."""
    if not hasattr(ssl.TLSVersion, version):
        return "unsupported-by-scanner"

    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = True
    context.verify_mode = ssl.CERT_REQUIRED
    context.load_default_certs()
    tls_version = getattr(ssl.TLSVersion, version)
    context.minimum_version = tls_version
    context.maximum_version = tls_version

    try:
        with socket.create_connection((host, 443), timeout=CONNECT_TIMEOUT) as raw:
            with context.wrap_socket(raw, server_hostname=host) as wrapped:
                return "supported:" + str(wrapped.version())
    except ssl.SSLError:
        return "not-supported"
    except (OSError, TimeoutError):
        return "inconclusive"


def check_tls_protocols(host, findings):
    results = {
        "tls_1_0": tls_handshake(host, "TLSv1"),
        "tls_1_1": tls_handshake(host, "TLSv1_1"),
        "tls_1_2": tls_handshake(host, "TLSv1_2"),
        "tls_1_3": tls_handshake(host, "TLSv1_3"),
    }

    old_supported = any(results[key].startswith("supported")
                        for key in ("tls_1_0", "tls_1_1"))
    if old_supported:
        add_finding(
            findings, "tls_old",
            "TLS 1.0/1.1 handshake succeeded: " +
            ", ".join(key.replace("_", ".").upper() + "=" + value
                      for key, value in results.items() if key in ("tls_1_0", "tls_1_1")),
        )

    if results["tls_1_2"] == "not-supported":
        add_finding(findings, "tls_modern",
                    "A TLS 1.2 handshake could not be negotiated.",
                    confidence="medium")
    return results


# ------------------------------------------------------------
# Certificate and HTTP redirect checks
# ------------------------------------------------------------

def check_certificate(host):
    context = ssl.create_default_context()
    try:
        # Resolve and reject non-public addresses before opening the socket.
        if not public_host(host):
            return {"ok": False, "error": "non-public-dns"}
        with socket.create_connection((host, 443), timeout=CONNECT_TIMEOUT) as raw:
            with context.wrap_socket(raw, server_hostname=host) as tls_socket:
                certificate = tls_socket.getpeercert()
                protocol = tls_socket.version()

        expiry_text = certificate.get("notAfter")
        if not expiry_text:
            return {"ok": False, "error": "certificate-date-unavailable"}
        expiry_timestamp = ssl.cert_time_to_seconds(expiry_text)
        days_left = int((expiry_timestamp - time.time()) / 86400)
        return {"ok": True, "days_left": days_left, "protocol": protocol}
    except ssl.SSLCertVerificationError:
        return {"ok": False, "error": "certificate-verification"}
    except ssl.SSLError:
        return {"ok": False, "error": "tls-error"}
    except (OSError, TimeoutError):
        return {"ok": False, "error": "connection"}


def check_http_redirect(host):
    session = new_session()
    response = None
    try:
        response = request_once(session, "http://" + host + "/", method="GET")
        status = response.status_code
        location = response.headers.get("Location", "")
        is_https_redirect = (
            status in (301, 302, 303, 307, 308)
            and location.lower().startswith("https://")
        )
        return {"checked": True, "redirects": is_https_redirect, "status": status}
    except requests.exceptions.Timeout:
        return {"checked": False, "reason": "timeout"}
    except requests.exceptions.RequestException:
        return {"checked": False, "reason": "connection"}
    finally:
        safe_close(response)
        session.close()


# ------------------------------------------------------------
# Exposed-file checks
# ------------------------------------------------------------

def check_sensitive_files(host, findings):
    results = {}
    session = new_session()
    try:
        for path in SENSITIVE_PATHS[:MAX_FILE_CHECKS]:
            response = None
            try:
                response = request_once(
                    session, "https://" + host + path, method="GET"
                )
                status = response.status_code
                content_type = response.headers.get("Content-Type", "")[:100]
                content_length = response.headers.get("Content-Length", "")
                sample = b""
                if status == 200:
                    try:
                        sample = response.raw.read(MAX_RESPONSE_SAMPLE, decode_content=True)
                    except Exception:
                        sample = b""

                # Reduce false positives: a successful response must look like a
                # file/config response, not a generic HTML application fallback.
                looks_like_file = (
                    "text/html" not in content_type.lower()
                    and (
                        path.endswith((".zip", ".sql", ".bak", ".DS_Store"))
                        or path in ("/.env", "/.git/config")
                    )
                )
                if status == 200 and looks_like_file:
                    results[path] = "potentially_accessible"
                    add_finding(
                        findings, "exposed_file",
                        "A request to " + path + " returned HTTP 200"
                        + (", Content-Type: " + content_type if content_type else "")
                        + (", Content-Length: " + content_length if content_length else "")
                        + ". File contents were not included in this report.",
                        confidence="medium",
                        extra=" (" + path + ")",
                    )
                elif status in (401, 403, 404, 410):
                    results[path] = "not_publicly_accessible"
                elif status == 200:
                    results[path] = "needs_manual_review"
                else:
                    results[path] = "inconclusive"
            except requests.exceptions.RequestException:
                results[path] = "inconclusive"
            finally:
                safe_close(response)
    finally:
        session.close()
    return results


# ------------------------------------------------------------
# Main scan
# ------------------------------------------------------------

def run_scan(host):
    started = time.time()
    findings = []
    checks = {
        "https": "not_checked",
        "headers": "not_checked",
        "cookies": "not_checked",
        "certificate": "not_checked",
        "http_redirect": "not_checked",
        "tls_protocols": "not_checked",
        "exposed_files": "not_checked",
    }
    details = {}
    session = new_session()
    response = None

    try:
        response = request_once(session, "https://" + host + "/", method="GET")
        headers = {key.lower(): value for key, value in response.headers.items()}
        checks["https"] = "passed"
        checks["headers"] = "completed"
        checks["cookies"] = "completed"
        check_security_headers(headers, findings)
        check_cookies(response, findings)
    except requests.exceptions.SSLError:
        checks["https"] = "failed"
        checks["headers"] = "inconclusive"
        checks["cookies"] = "inconclusive"
        add_custom_finding(
            findings,
            "HTTPS certificate or TLS validation failed",
            "high",
            "Browsers may warn visitors when the HTTPS connection cannot be validated.",
            "Check the certificate chain, hostname, expiry date, and TLS configuration with your hosting provider.",
            "The scanner's HTTPS request failed certificate or TLS validation.",
            owasp="Cryptographic Failures",
        )
    except requests.exceptions.Timeout:
        checks["https"] = checks["headers"] = checks["cookies"] = "inconclusive"
    except requests.exceptions.RequestException:
        checks["https"] = checks["headers"] = checks["cookies"] = "inconclusive"
    finally:
        safe_close(response)
        session.close()

    http_result = check_http_redirect(host)
    if http_result["checked"]:
        checks["http_redirect"] = "completed"
        if not http_result["redirects"]:
            add_finding(findings, "http_redirect",
                        "HTTP returned status " + str(http_result["status"])
                        + " without an HTTPS redirect.",
                        owasp="Cryptographic Failures")
    else:
        checks["http_redirect"] = "inconclusive"

    certificate = check_certificate(host)
    details["certificate"] = certificate
    if certificate["ok"]:
        checks["certificate"] = "completed"
        if certificate["days_left"] < 0:
            add_custom_finding(
                findings, "SSL certificate has expired", "high",
                "An expired certificate causes browser trust warnings and prevents normal certificate validation.",
                "Renew and install a valid certificate for this hostname.",
                "The validated certificate has expired.",
                owasp="Cryptographic Failures",
            )
        elif certificate["days_left"] < 14:
            add_custom_finding(
                findings, "SSL certificate expires soon", "medium",
                "A certificate that expires soon may cause service interruptions if it is not renewed.",
                "Renew the certificate and enable automatic renewal where supported.",
                "The certificate has approximately " + str(certificate["days_left"]) + " days remaining.",
                owasp="Cryptographic Failures",
            )
    else:
        checks["certificate"] = "inconclusive"

    tls_results = check_tls_protocols(host, findings)
    details["tls"] = tls_results
    if any(value != "inconclusive" and value != "unsupported-by-scanner"
           for value in tls_results.values()):
        checks["tls_protocols"] = "completed"
    else:
        checks["tls_protocols"] = "inconclusive"

    file_results = check_sensitive_files(host, findings)
    details["exposed_files"] = file_results
    if file_results and all(value != "inconclusive" for value in file_results.values()):
        checks["exposed_files"] = "completed"
    else:
        checks["exposed_files"] = "partial" if file_results else "inconclusive"

    score = finish(findings)
    completed = sum(1 for value in checks.values()
                    if value in ("passed", "completed"))
    total = len(checks)
    if completed == total:
        status = "completed"
    elif completed == 0:
        status = "inconclusive"
    else:
        status = "partial"

    return {
        "score": score,
        "findings": findings,
        "checks": checks,
        "status": status,
        "completed_checks": completed,
        "total_checks": total,
        "details": details,
        "duration_seconds": round(time.time() - started, 2),
    }


# ------------------------------------------------------------
# Routes
# ------------------------------------------------------------

@app.route("/")
def home():
    return app.send_static_file("index.html")


@app.route("/health")
def health():
    return jsonify({"status": "ok", "app": "VulnScan"})


@app.route("/verify/start")
def verify_start():
    host = clean_host("url")
    if not host:
        return jsonify({"error": "Provide a valid public website hostname."}), 400

    database = load_db()
    record = database.get(host)
    if not isinstance(record, dict) or not record.get("token"):
        database[host] = {
            "token": secrets.token_urlsafe(32),
            "verified": False,
            "created_at": datetime.now(timezone.utc).isoformat(),
        }
        try:
            save_db(database)
        except OSError:
            logger.exception("Could not save verification record")
            return jsonify({"error": "Verification storage is unavailable."}), 500

    log_event("verify_start", host, "token-issued")
    return jsonify({
        "target": host,
        "token": database[host]["token"],
        "do_this": (
            "Create a file named vulnscan-verify.txt in the root of your "
            "website. Put only the token in the file, publish the change, "
            "then use the verification check."
        ),
    })


@app.route("/verify/check")
def verify_check():
    host = clean_host("url")
    if not host:
        return jsonify({"error": "Provide a valid public website hostname."}), 400

    database = load_db()
    record = database.get(host)
    if not isinstance(record, dict) or not record.get("token"):
        return jsonify({
            "error": "Start ownership verification before checking the token."
        }), 400

    session = new_session()
    response = None
    try:
        response = request_once(
            session, "https://" + host + "/vulnscan-verify.txt", method="GET"
        )
        # Read only a small amount; verification tokens are short.
        body = response.raw.read(2048, decode_content=True).decode(
            "utf-8", "replace"
        ).strip()
        if response.status_code == 200 and secrets.compare_digest(
            body, str(record["token"])
        ):
            record["verified"] = True
            record["verified_at"] = datetime.now(timezone.utc).isoformat()
            database[host] = record
            try:
                save_db(database)
            except OSError:
                logger.exception("Could not save verified status")
                return jsonify({
                    "error": "Token matched, but verification storage failed."
                }), 500
            log_event("verify_check", host, "verified")
            return jsonify({"target": host, "verified": True})
    except requests.exceptions.RequestException:
        pass
    finally:
        safe_close(response)
        session.close()

    log_event("verify_check", host, "not-verified")
    return jsonify({
        "target": host,
        "verified": False,
        "hint": (
            "The verification file was not found or its content did not match. "
            "Check the exact filename and token, publish the change, and try again."
        ),
    }), 403


@app.route("/scan")
def scan():
    host = clean_host("url")
    if not host:
        return jsonify({"error": "Provide a valid public website hostname."}), 400
    if not is_verified(host):
        log_event("scan", host, "blocked-not-verified")
        return jsonify({
            "error": "Website ownership has not been verified.",
            "next": "/verify/start?url=" + host,
        }), 403
    if rate_limited():
        log_event("scan", host, "blocked-rate-limit")
        return jsonify({"error": "Scan limit reached. Please try again later."}), 429

    result = run_scan(host)
    log_event("scan", host,
              "status=" + result["status"] + ", score=" + str(result["score"]))
    return jsonify({
        "target": host,
        "score": result["score"],
        "issues": len(result["findings"]),
        "findings": result["findings"],
        "checks": result["checks"],
        "status": result["status"],
        "completed_checks": result["completed_checks"],
        "total_checks": result["total_checks"],
        "duration_seconds": result["duration_seconds"],
        "details": result["details"],
    })


@app.route("/ports")
def ports_disabled():
    return jsonify({
        "error": "Port scanning is not available in this passive scanner.",
        "message": (
            "VulnScan focuses on low-impact website configuration checks. "
            "Review exposed services through your hosting provider's security dashboard."
        ),
    }), 410


@app.errorhandler(404)
def not_found(_error):
    return jsonify({"error": "Endpoint not found."}), 404


@app.errorhandler(405)
def method_not_allowed(_error):
    return jsonify({"error": "This HTTP method is not supported."}), 405


@app.errorhandler(413)
def request_too_large(_error):
    return jsonify({"error": "Request body is too large."}), 413


@app.errorhandler(500)
def internal_error(error):
    logger.error("Unhandled application error: %s", error)
    return jsonify({"error": "An internal server error occurred."}), 500


@app.after_request
def security_headers(response):
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; "
        "script-src 'self'; "
        "style-src 'self' https://fonts.googleapis.com; "
        "font-src 'self' https://fonts.gstatic.com; "
        "img-src 'self' data:; "
        "connect-src 'self'; "
        "frame-ancestors 'none'; "
        "base-uri 'self'; "
        "form-action 'self'"
    )
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    if request.is_secure or request.headers.get("X-Forwarded-Proto") == "https":
        response.headers["Strict-Transport-Security"] = "max-age=31536000"
    return response


@app.route("/vulnscan-verify.txt")
def own_verify():
    own_host = os.environ.get("RENDER_EXTERNAL_HOSTNAME", "").lower()
    request_host = request.host.split(":", 1)[0].lower()
    if own_host and request_host == own_host:
        record = load_db().get(own_host, {})
        token = record.get("token", "") if isinstance(record, dict) else ""
        if token:
            return token, 200, {"Content-Type": "text/plain; charset=utf-8"}
    return "Not found", 404, {"Content-Type": "text/plain; charset=utf-8"}


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=int(os.environ.get("PORT", 5000)), debug=False)
