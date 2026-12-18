# VulnScan

A web-based security scanner that checks a website for common weaknesses and writes a report explaining each problem, how attackers abuse it, and how to fix it.

Built with Python (Flask), HTML, CSS and JavaScript.

Live demo: https://vulnscan-pryg.onrender.com

Live demo: https://vulnscan-pryg.onrender.com

## Ethics first

Scanning a site you do not own is illegal in most countries. VulnScan only scans sites whose owner has proven ownership by placing a secret code file on the site. It also limits scans per hour and logs every request.

## What it checks

- HTTPS availability, HTTP to HTTPS redirect, SSL certificate validity and expiry
- Outdated TLS versions (1.0 and 1.1)
- Missing security headers: HSTS, CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy
- Technology and version leaks in headers
- Cookie flags (Secure, HttpOnly) and open CORS policy
- Exposed sensitive files: .env, .git, database backups, phpinfo, admin pages
- Risky open ports: FTP, SSH, Telnet, SMB, databases, Remote Desktop, Redis

## The report

Each finding has a risk level (critical, high, medium, low), an OWASP category, an explanation of how attackers can abuse it, and exact fix steps. The page shows an overall score out of 100 and can be saved as a PDF.

## How ownership verification works

1. The user asks for a code for their domain.
2. They publish the code in a file named vulnscan-verify.txt at the root of their site.
3. VulnScan reads the file. Only someone who controls the site can place it.
4. Only then are scans allowed.

## Run it

    pip install -r requirements.txt
    python app.py

Open http://127.0.0.1:5000 in a browser.

## Project structure

    app.py            Flask backend: checks, report cards, ownership, rate limit, logging
    static/index.html Frontend: scan form, verification steps, report page

## Limitations

VulnScan performs passive, non-intrusive checks only. It does not exploit anything, and it does not replace a professional security audit.

## Author

Wesamba Innocent, Computer Science student, aspiring cybersecurity professional.
