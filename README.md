# VulnScan

A simple website security scanner that checks a site for common weaknesses and explains each one in plain language, with how attackers could abuse it and how to fix it.

**Live demo:** https://vulnscan-pryg.onrender.com/

## What it checks

- **Open ports**: finds exposed services such as FTP, Telnet, and databases
- **Security headers**: HSTS, CSP, X-Frame-Options, and more
- **HTTPS and SSL**: certificate validity and secure connection
- **Exposed files**: sensitive paths such as `.env` and `/admin`

## What makes it different

- Plain-language explanations, not just technical output
- A report for every finding: what it is, how it can be abused, and how to prevent it
- Built for students and small site owners who are new to security

## Screenshots

[Add 2-3 screenshots: the home page, a scan running, and a report]

## How it works

1. You enter a website address
2. The Flask backend runs each check (ports, headers, SSL, files)
3. Results are collected and shown as a report with fixes

## Tech stack

- Python and Flask (backend)
- HTML, CSS, and JavaScript (frontend)
- Hosted on Render

## Run it locally

```bash
git clone https://github.com/wesambainnocent2401/vulnscan.git
cd vulnscan
pip install -r requirements.txt
python app.py
```

Then open `http://localhost:5000` in your browser.

## Responsible use

Only scan websites you own or have written permission to test. Scanning other people's sites without permission may be illegal. The author is not responsible for misuse.

## What I learned

[Write 3-4 lines: e.g. how security headers protect users, how port scanning works, and what challenges you faced]

## Future improvements

- [Add features you want next, e.g. Kiswahili support, security score A to F]

## Author

**Wesamba Innocent**
Computer Science student at Kibabii University, aiming for cybersecurity
GitHub: [wesambainnocent2401](https://github.com/wesambainnocent2401)
