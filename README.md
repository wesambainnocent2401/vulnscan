VulnScan 🛡️

Website Security Scanner

VulnScan is a web-based security scanning application designed to identify common website security configuration weaknesses and generate easy-to-understand reports with recommendations for improvement.

Built with Python, Flask, HTML, CSS, and JavaScript, VulnScan helps website owners understand basic security risks and improve their website protection.

Live Demo: https://vulnscan-pryg.onrender.com

---

🎯 Project Overview

The goal of VulnScan is to make basic website security assessment easier to understand and accessible to learners, developers, and website owners.

Instead of simply identifying security weaknesses, VulnScan explains:

- What the security issue means.
- Why it matters.
- How it could affect a website.
- What steps can help fix it.
- How serious the finding is.

---

✨ Key Features

- Website Ownership Verification: Requires website owners to publish a verification token before scanning.
- HTTPS Checks: Checks HTTPS availability and certificate validity.
- Security Header Analysis: Checks for important headers such as HSTS, CSP, X-Frame-Options, and Referrer-Policy.
- Cookie Security Checks: Examines Secure, HttpOnly, and SameSite attributes.
- CORS Configuration Checks: Identifies wildcard cross-origin policies.
- Technology Information Disclosure: Identifies potentially revealing server headers.
- Risk Assessment: Assigns severity levels to identified findings.
- Evidence-Based Reports: Provides observations and confidence levels for findings.
- Security Recommendations: Explains how identified issues can be addressed.
- PDF Reports: Allows reports to be printed or saved as PDF.
- Rate Limiting: Restricts excessive scanning requests.
- Activity Logging: Records important application events.

---

🔐 Ethical Use and Authorization

VulnScan is designed for authorized defensive security assessment.

Before scanning a website, ownership must be verified.

How verification works

1. Enter the website address.
2. Request a verification token.
3. Create a file named "vulnscan-verify.txt" in the website's public root directory.
4. Place the provided token inside the file.
5. Publish the file.
6. Complete verification in VulnScan.

Only verified websites can proceed to scanning.

Important: Only scan websites you own or have explicit permission to assess. Ownership verification and rate limiting are safeguards, not a substitute for legal authorization.

---

📊 Risk Classification

VulnScan organizes findings into four severity levels:

Severity| Meaning
Critical| A potentially serious security weakness
High| A significant security concern
Medium| A weakness that should be addressed
Low| A security improvement worth considering

Each finding includes an explanation, supporting evidence, confidence level, and recommended fix.

---

🛠️ Technologies Used

Technology| Purpose
Python| Backend programming
Flask| Web application framework
HTML5| Page structure
CSS3| Interface design
JavaScript| Frontend functionality
Requests| HTTP communication
SSL / Socket| Connection and certificate checks
Render| Application hosting

---

📁 Project Structure

VulnScan/
│
├── app.py
├── requirements.txt
│
└── static/
    ├── index.html
    ├── style.css
    └── app.js

---

🚀 Installation and Setup

1. Clone the repository

git clone https://github.com/wesambainnocent2401/vulnscan

2. Enter the project directory

cd VulnScan

3. Install dependencies

pip install -r requirements.txt

4. Start the application

python app.py

5. Open VulnScan

Visit:

http://127.0.0.1:5000

---

⚠️ Limitations

- VulnScan performs basic defensive security configuration checks.
- Some checks may be inconclusive because of network restrictions or server configurations.
- Automated findings may contain false positives.
- A security score is an indicative assessment, not a guarantee of website security.
- VulnScan does not replace a professional penetration test or comprehensive security audit.
- Only the checks implemented in the current application version are available.

---

🔮 Future Improvements

Planned improvements include:

- More accurate TLS configuration analysis.
- Expanded security header checks.
- Improved vulnerability detection and false-positive reduction.
- Detailed evidence collection.
- Enhanced security scoring.
- PDF report generation improvements.
- Scan history and user accounts.
- Better reporting and remediation guidance.

---

👨‍💻 Author

Wesamba Innocent

Computer Science Student | Aspiring Cybersecurity Professional

Interested in cybersecurity, secure systems, software development, and building practical technology solutions.

---

📜 Disclaimer

VulnScan is an educational and defensive cybersecurity project. It is provided for learning and authorized security assessment purposes only.

The developer is not responsible for unauthorized use or misuse of this application.

---

VulnScan — Discover weaknesses. Understand risks. Improve security.
