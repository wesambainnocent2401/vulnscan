import ipaddress
import json
import logging
import os
import re
import secrets
import socket
import ssl
import tempfile
import time
from datetime import datetime, timezone
from urllib.parse import urlparse

import requests
from flask import Flask, jsonify, request
from werkzeug.middleware.proxy_fix import ProxyFix


# ------------------------------------------------------------
# VulnScan
# Defensive security checks for websites whose ownership has
# been verified by placing a one-time file on the website.
# ------------------------------------------------------------

app = Flask(__name__, static_folder="static")
app.config["JSON_SORT_KEYS"] = False

# Render normally runs behind one trusted reverse proxy.
# If you deploy somewhere else, review this setting first.
if os.environ.get("RENDER"):
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)

USER_AGENT = "VulnScan-Student/2.0 (authorized defensive checks)"
REQUEST_TIMEOUT = (5, 10)  # connect timeout, read timeout
MAX_SCANS_PER_HOUR = 5
MAX_GLOBAL_SCANS_PER_HOUR = 60
RATE_WINDOW = 3600

DB_FILE = os.environ.get("VULNSCAN_DB", "verify.json")
LOG_FILE = os.environ.get("VULNSCAN_LOG", "scan_log.txt")

PENALTY = {
    "critical": 25,
    "high": 15,
    "medium": 8,
    "low": 3,
}
ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}

# Each check has a stable ID so repeated observations can be combined.
CARDS = {
    "hsts": {
        "title": "HSTS header missing",
        "risk": "medium",
        "attack": "Without HSTS, browsers may accept an unencrypted connection before they have learned the site's HTTPS policy.",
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
        "attack": "Without framing restrictions, another website may be able to embed pages in a frame and attempt deceptive user-interface interactions.",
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
        "attack": "A cookie without Secure may be sent over an unencrypted HTTP connection in situations where the browser sends that cookie.",
        "fix": "Set the Secure attribute on cookies that should only travel over HTTPS.",
    },
    "cookie_httponly": {
        "title": "Cookie missing HttpOnly flag",
        "risk": "medium",
        "attack": "A cookie without HttpOnly may be readable by page scripts, increasing the impact of a successful script-injection issue.",
        "fix": "Set HttpOnly on session cookies that do not need to be accessed by JavaScript.",
    },
    "cookie_samesite": {
        "title": "Cookie missing SameSite attribute",
        "risk": "low",
        "attack": "SameSite helps control when browsers attach cookies to cross-site requests and can reduce some cross-site request risks.",
        "fix": "Set SameSite=Lax or Strict where compatible with the application's login and navigation flows.",
    },
    "cors": {
        "title": "Wildcard CORS origin observed",
        "risk": "low",
        "attack": "A wildcard Access-Control-Allow-Origin response allows browser scripts from any origin to read responses that do not require credentials. This is not automatically a data exposure.",
        "fix": "If cross-origin access is needed, allow only the specific trusted origins required by the application.",
    },
}


# ------------------------------------------------------------
# Logging
# ------------------------------------------------------------

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(message)s",
)
logger = logging.getLogger("vulnscan")


def client_ip():
    """Use the address supplied by Flask/Werkzeug after proxy handling."""
    return request.remote_addr or "unknown"


def log_event(action, host, result):
    # Avoid writing verification tokens or response bodies to the log.
    logger.info(
        "%s | client=%s | host=%s | result=%s",
        action,
        client_ip(),
        host or "-",
        result,
    )


# ------------------------------------------------------------
# Ownership database
# ------------------------------------------------------------

def load_db():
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
    """Write atomically so an interrupted write does not corrupt the file."""
    folder = os.path.dirname(os.path.abspath(DB_FILE))
    os.makedirs(folder, exist_ok=True)

    temp_path = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=folder,
            delete=False,
        ) as temp_file:
            json.dump(data, temp_file, indent=2)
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
    """Accept a hostname or HTTP(S) URL; reject credentials and odd ports."""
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

        # This project currently accepts DNS hostnames, not raw IP addresses.
        if len(host) > 253 or not HOST_PATTERN.fullmatch(host):
            return None
        if ".." in host or host.startswith(".") or host.endswith("."):
            return None
        if any(not label or len(label) > 63 for label in host.split(".")):
            return None

        return host
    except (ValueError, UnicodeError):
        return None


def public_host(host):
    """
    Reject private, loopback, link-local, reserved and non-global DNS answers.

    Note: DNS validation alone is not a complete defence against DNS rebinding.
    For a public production scanner, pin the validated address at connection
    time using a carefully tested transport adapter or an outbound proxy.
    """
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

rate_hits = {}


def rate_limited():
    """Simple in-process limit; use Redis/database for multi-worker production."""
    now = time.time()
    ip_key = client_ip()
    limits = (
        (ip_key, MAX_SCANS_PER_HOUR),
        ("__all__", MAX_GLOBAL_SCANS_PER_HOUR),
    )

    for key, limit in limits:
        recent = [
            stamp for stamp in rate_hits.get(key, [])
            if now - stamp < RATE_WINDOW
        ]
        rate_hits[key] = recent
        if len(recent) >= limit:
            return True

    for key, _ in limits:
        rate_hits.setdefault(key, []).append(now)

    return False


# ------------------------------------------------------------
# HTTP helpers
# ------------------------------------------------------------

def new_session():
    session = requests.Session()
    session.headers.update({"User-Agent": USER_AGENT})
    # Do not inherit proxy settings from an untrusted process environment.
    session.trust_env = False
    return session


def request_once(session, url):
    """
    Make one HTTPS/HTTP request without following redirects.
    Redirect targets are deliberately not fetched automatically.
    """
    response = session.get(
        url,
        timeout=REQUEST_TIMEOUT,
        allow_redirects=False,
        stream=True,
        verify=True,
    )
    return response


def fetch_headers(host, scheme="https"):
    url = scheme + "://" + host + "/"
    session = new_session()
    try:
        response = request_once(session, url)
        headers = {key.lower(): value for key, value in response.headers.items()}
        status = response.status_code
        response.close()
        return {
            "ok": True,
            "status": status,
            "headers": headers,
            "error": None,
        }
    except requests.exceptions.SSLError:
        return {"ok": False, "status": None, "headers": {}, "error": "ssl"}
    except requests.exceptions.Timeout:
        return {"ok": False, "status": None, "headers": {}, "error": "timeout"}
    except requests.exceptions.ConnectionError:
        return {"ok": False, "status": None, "headers": {}, "error": "connection"}
    except requests.exceptions.RequestException:
        return {"ok": False, "status": None, "headers": {}, "error": "request"}
    finally:
        session.close()


# ------------------------------------------------------------
# Findings and evidence
# ------------------------------------------------------------

def add_finding(findings, key, evidence, confidence="high", extra=""):
    card = CARDS[key]
    title = card["title"] + extra

    # Avoid duplicate findings with the same title.
    if any(item["title"] == title for item in findings):
        return

    findings.append({
        "title": title,
        "risk": card["risk"],
        "attack": card["attack"],
        "fix": card["fix"],
        "evidence": evidence,
        "confidence": confidence,
        "owasp": "Security Misconfiguration",
    })


def finish(findings):
    findings.sort(key=lambda item: ORDER.get(item.get("risk"), 99))

    score = 100
    for finding in findings:
        score -= PENALTY.get(finding.get("risk"), 0)

    score = max(0, min(100, score))
    return score


def check_security_headers(headers, findings):
    if "strict-transport-security" not in headers:
        add_finding(
            findings, "hsts",
            "The HTTPS response did not include a Strict-Transport-Security header.",
        )

    csp = headers.get("content-security-policy", "")
    if not csp:
        add_finding(
            findings, "csp",
            "The HTTPS response did not include Content-Security-Policy.",
        )

    frame_ancestors = "frame-ancestors" in csp.lower()
    if "x-frame-options" not in headers and not frame_ancestors:
        add_finding(
            findings, "xfo",
            "Neither X-Frame-Options nor a CSP frame-ancestors directive was observed.",
        )

    if headers.get("x-content-type-options", "").lower() != "nosniff":
        add_finding(
            findings, "xcto",
            "X-Content-Type-Options was missing or did not have the value nosniff.",
        )

    if "referrer-policy" not in headers:
        add_finding(
            findings, "refpol",
            "The HTTPS response did not include Referrer-Policy.",
        )

    server = headers.get("server", "")
    powered_by = headers.get("x-powered-by", "")
    banner = powered_by or server

    if banner and re.search(r"\d", banner):
        add_finding(
            findings, "leak",
            "Observed response header: " + ("X-Powered-By" if powered_by else "Server")
            + " = " + banner[:120],
            confidence="medium",
        )

    if headers.get("access-control-allow-origin", "").strip() == "*":
        add_finding(
            findings, "cors",
            "Access-Control-Allow-Origin was exactly '*'. This observation alone does not prove exposure of private data.",
            confidence="high",
        )


def check_cookies(response, findings):
    try:
        cookie_headers = response.raw.headers.getlist("Set-Cookie")
    except (AttributeError, TypeError):
        cookie_headers = []

    for cookie_header in cookie_headers:
        if not isinstance(cookie_header, str):
            continue

        parts = [part.strip().lower() for part in cookie_header.split(";")]
        cookie_name = cookie_header.split("=", 1)[0].strip()[:60]
        attributes = set(parts[1:])

        if "secure" not in attributes:
            add_finding(
                findings, "cookie_secure",
                "Cookie '" + cookie_name + "' was set without the Secure attribute.",
                extra=" (" + cookie_name + ")",
            )

        if "httponly" not in attributes:
            add_finding(
                findings, "cookie_httponly",
                "Cookie '" + cookie_name + "' was set without the HttpOnly attribute.",
                extra=" (" + cookie_name + ")",
            )

        if not any(part.startswith("samesite=") for part in attributes):
            add_finding(
                findings, "cookie_samesite",
                "Cookie '" + cookie_name + "' was set without a SameSite attribute.",
                confidence="medium",
                extra=" (" + cookie_name + ")",
            )


def check_certificate(host):
    """Return certificate details or a safe, non-sensitive error category."""
    context = ssl.create_default_context()

    try:
        with socket.create_connection((host, 443), timeout=8) as raw_socket:
            with context.wrap_socket(raw_socket, server_hostname=host) as tls_socket:
                certificate = tls_socket.getpeercert()
                protocol = tls_socket.version()

        expiry_text = certificate.get("notAfter")
        if not expiry_text:
            return {"ok": False, "error": "certificate-date-unavailable"}

        expiry_timestamp = ssl.cert_time_to_seconds(expiry_text)
        days_left = int((expiry_timestamp - time.time()) / 86400)

        return {
            "ok": True,
            "days_left": days_left,
            "protocol": protocol,
        }

    except ssl.SSLCertVerificationError:
        return {"ok": False, "error": "certificate-verification"}
    except ssl.SSLError:
        return {"ok": False, "error": "tls-error"}
    except (socket.timeout, TimeoutError):
        return {"ok": False, "error": "timeout"}
    except OSError:
        return {"ok": False, "error": "connection"}


def check_http_redirect(host):
    """Check whether the plain HTTP homepage redirects to HTTPS."""
    session = new_session()
    try:
        response = request_once(session, "http://" + host + "/")
        status = response.status_code
        location = response.headers.get("Location", "")
        response.close()

        if status in (301, 302, 307, 308) and location.lower().startswith("https://"):
            return {"checked": True, "redirects": True, "status": status}

        return {"checked": True, "redirects": False, "status": status}

    except requests.exceptions.Timeout:
        return {"checked": False, "reason": "timeout"}
    except requests.exceptions.RequestException:
        return {"checked": False, "reason": "connection"}
    finally:
        session.close()


# ------------------------------------------------------------
# Main scan: passive HTTPS configuration checks only
# ------------------------------------------------------------

def run_scan(host):
    findings = []
    checks = {
        "https": "not_checked",
        "headers": "not_checked",
        "cookies": "not_checked",
        "certificate": "not_checked",
        "http_redirect": "not_checked",
    }

    session = new_session()
    response = None

    try:
        response = request_once(session, "https://" + host + "/")
        headers = {key.lower(): value for key, value in response.headers.items()}

        checks["https"] = "passed"
        checks["headers"] = "completed"
        checks["cookies"] = "completed"

        check_security_headers(headers, findings)
        check_cookies(response, findings)

        http_result = check_http_redirect(host)
        if http_result["checked"]:
            checks["http_redirect"] = "completed"
            if not http_result["redirects"]:
                findings.append({
                    "title": "HTTP does not redirect to HTTPS",
                    "risk": "high",
                    "attack": "Visitors who use an HTTP address may initially connect without transport encryption.",
                    "fix": "Configure the web server or hosting platform to redirect HTTP requests to HTTPS.",
                    "evidence": "The HTTP homepage returned status "
                    + str(http_result["status"])
                    + " without an HTTPS redirect.",
                    "confidence": "high",
                    "owasp": "Cryptographic Failures",
                })
        else:
            checks["http_redirect"] = "inconclusive"

    except requests.exceptions.SSLError:
        checks["https"] = "failed"
        findings.append({
            "title": "HTTPS certificate or TLS validation failed",
            "risk": "high",
            "attack": "Browsers may warn visitors when the HTTPS connection cannot be validated. The exact cause needs investigation.",
            "fix": "Check the certificate chain, hostname, expiry date, and TLS configuration with your hosting provider.",
            "evidence": "The scanner's HTTPS request failed certificate or TLS validation.",
            "confidence": "high",
            "owasp": "Cryptographic Failures",
        })

    except requests.exceptions.Timeout:
        checks["https"] = "inconclusive"
        checks["headers"] = "inconclusive"
        checks["cookies"] = "inconclusive"

    except requests.exceptions.ConnectionError:
        checks["https"] = "inconclusive"
        checks["headers"] = "inconclusive"
        checks["cookies"] = "inconclusive"

    except requests.exceptions.RequestException:
        checks["https"] = "inconclusive"
        checks["headers"] = "inconclusive"
        checks["cookies"] = "inconclusive"

    finally:
        if response is not None:
            response.close()
        session.close()

    certificate = check_certificate(host)
    if certificate["ok"]:
        checks["certificate"] = "completed"
        if certificate["days_left"] < 0:
            findings.append({
                "title": "SSL certificate has expired",
                "risk": "high",
                "attack": "An expired certificate causes browser trust warnings and prevents normal certificate validation.",
                "fix": "Renew and install a valid certificate for this hostname.",
                "evidence": "The validated certificate has expired.",
                "confidence": "high",
                "owasp": "Cryptographic Failures",
            })
        elif certificate["days_left"] < 14:
            findings.append({
                "title": "SSL certificate expires soon",
                "risk": "medium",
                "attack": "A certificate that expires soon may cause service interruptions if it is not renewed.",
                "fix": "Renew the certificate and enable automatic renewal where supported.",
                "evidence": "The certificate has approximately "
                + str(certificate["days_left"]) + " days remaining.",
                "confidence": "high",
                "owasp": "Cryptographic Failures",
            })
    else:
        checks["certificate"] = "inconclusive"

    score = finish(findings)
    completed = sum(
        1 for value in checks.values()
        if value in ("passed", "completed")
    )
    total = len(checks)

    if completed == total:
        scan_status = "completed"
    elif completed == 0:
        scan_status = "inconclusive"
    else:
        scan_status = "partial"

    return {
        "score": score,
        "findings": findings,
        "checks": checks,
        "status": scan_status,
        "completed_checks": completed,
        "total_checks": total,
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
            session,
            "https://" + host + "/vulnscan-verify.txt",
        )
        body = response.content[:2048].decode("utf-8", "replace").strip()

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
        if response is not None:
            response.close()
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

    started = time.time()
    result = run_scan(host)
    duration = round(time.time() - started, 2)

    log_event(
        "scan",
        host,
        "status=" + result["status"] + ", score=" + str(result["score"]),
    )

    return jsonify({
        "target": host,
        "score": result["score"],
        "issues": len(result["findings"]),
        "findings": result["findings"],
        "checks": result["checks"],
        "status": result["status"],
        "completed_checks": result["completed_checks"],
        "total_checks": result["total_checks"],
        "duration_seconds": duration,
    })


@app.route("/ports")
def ports_disabled():
    return jsonify({
        "error": "The port-checking endpoint is disabled in this version.",
        "message": (
            "VulnScan currently focuses on passive HTTPS configuration checks. "
            "Use your hosting provider's security dashboard to review exposed services."
        ),
    }), 410


@app.errorhandler(404)
def not_found(_error):
    return jsonify({"error": "Endpoint not found."}), 404


@app.errorhandler(405)
def method_not_allowed(_error):
    return jsonify({"error": "This HTTP method is not supported."}), 405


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
        "font-src https://fonts.gstatic.com; "
        "img-src 'self' data:; "
        "connect-src 'self'; "
        "frame-ancestors 'none'; "
        "base-uri 'self'; "
        "form-action 'self'"
    )
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Permissions-Policy"] = (
        "camera=(), microphone=(), geolocation=()"
    )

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
    # Local development only. Render should start the app with Gunicorn.
    app.run(host="127.0.0.1", port=int(os.environ.get("PORT", 5000)), debug=False)
