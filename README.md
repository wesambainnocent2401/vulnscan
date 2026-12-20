🛡️ VulnScan

A defensive website security scanner that helps users identify common website security weaknesses and understand how to address them.

VulnScan checks selected security configurations and presents findings in plain language, including potential risks and recommended remediation steps.

Live Demo: https://vulnscan-pryg.onrender.com/

🚀 Features

- Open Ports: Identifies selected exposed network services.
- Security Headers: Checks headers such as HSTS, CSP and X-Frame-Options.
- HTTPS & SSL: Examines HTTPS configuration and SSL certificate validity.
- Exposed Files: Checks selected paths that may unintentionally expose sensitive information.
- Security Reports: Presents findings with explanations, potential impact and recommended fixes.

💡 Project Goals

VulnScan was created to make basic website security checks easier to understand, especially for students and small website owners.

Its main goals are to:

- Explain security findings in simple language.
- Help users understand common website security weaknesses.
- Provide practical remediation guidance.
- Encourage responsible security testing.

📸 Screenshots

Homepage

"VulnScan Homepage" (assets/vulnscan-home.png)

Scan Results

"VulnScan Results" (assets/vulnscan-results.png)

Security Findings

"VulnScan Findings" (assets/vulnscan-findings.png)

⚙️ How It Works

1. The user enters a website address.
2. The Flask backend performs the selected security checks.
3. The application collects the results.
4. Findings are presented in a report with explanations and recommendations.

🧰 Technology Stack

Technology| Purpose
Python| Backend programming
Flask| Web application framework
HTML| Page structure
CSS| Styling and layout
JavaScript| Frontend interactions
Render| Application hosting

💻 Run Locally

Requirements

- Python 3
- Git
- pip

Installation

git clone https://github.com/wesambainnocent2401/vulnscan.git

cd vulnscan

pip install -r requirements.txt

python app.py

Open your browser and visit:

http://localhost:5000

🔐 Responsible Use

VulnScan is intended for educational and defensive security purposes.

- Only scan websites you own or have explicit permission to test.
- Do not use the application to access, disrupt or damage systems.
- Respect applicable laws and website policies.

VulnScan performs selected checks and does not guarantee that a website is completely secure. Its findings should be treated as indicators for further investigation, not a full security audit.

👨‍💻 Author

Wesamba Innocent

Computer Science Student | Aspiring Cybersecurity Professional

Interested in cybersecurity, web application security, system protection and building practical security tools.

GitHub: "@wesambainnocent2401" (https://github.com/wesambainnocent2401)

Portfolio: https://wesambainnocent.vercel.app

---

Think Like an Attacker. Defend Like a Professional.
