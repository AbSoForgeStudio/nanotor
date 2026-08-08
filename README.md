<div align="center">

<img src="static/img/logo.svg" width="90" alt="NanoTor Lab Logo">

# 🛡️ NanoTor Lab

**A professional all-in-one cybersecurity toolkit & student training platform.**

**30+ fully-working security tools · Learning Academy · CTF Challenges · Django Admin**

![Python](https://img.shields.io/badge/Python-3.9%2B-3776AB?logo=python&logoColor=white)
![Django](https://img.shields.io/badge/Django-5.x-092E20?logo=django&logoColor=white)
![License](https://img.shields.io/badge/License-MIT-22d3ee)
![Tools](https://img.shields.io/badge/Tools-30%2B-34d399)
![Status](https://img.shields.io/badge/Status-Active-22d3ee)

*Cybersecurity tools & training for educational and authorized testing use only.*

</div>

---

## ✨ What is NanoTor Lab?

NanoTor Lab is **two platforms in one**, now powered by Django:

| 🛠️ **Security Tools** | 🎓 **Cyber Academy** |
|---|---|
| 30+ fully-functional tools running locally | Structured curriculum for security students |
| Every tool is a Django function view — HTML form in, HTML result out | Lessons with quizzes & automatic progress tracking |
| Passwords, hashing, crypto, network, web, OSINT | Cybersecurity glossary (60+ terms) |
| No API keys required (free public APIs only) | 6 beginner-friendly CTF challenges |

Every tool **actually works** — this isn't a mockup. Start the server, open your browser, and everything runs.

---

## 🚀 Quick Start

### Prerequisites
- Python **3.9+**
- pip

### Run (one command)

```bash
# Linux / macOS
chmod +x run.sh && ./run.sh

# or manually
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
python manage.py migrate
python manage.py init_admin        # seeds superuser admin/admin
python manage.py runserver 127.0.0.1:8000
```

Then open **http://127.0.0.1:8000** in your browser. 🎉

**Default superuser:** `admin` / `admin` — **change it after first login!**

---

## ☁️ Deploy to Render (free, live in minutes)

The repo ships with a **`render.yaml` Blueprint** — one-click production deployment with a free PostgreSQL database:

1. Create an account at **[render.com](https://render.com)** (free tier).
2. Click **New → Blueprint**.
3. Connect your GitHub account and pick the `nanotor` repo.
4. Render reads `render.yaml`, provisions the **free web service + free PostgreSQL**, and deploys automatically.

What happens automatically:
- `pip install` + `collectstatic` during build
- `migrate` + `init_admin` (seeds `admin/admin` superuser) on every start
- Static files served via **WhiteNoise**, HTTPS enforced, `DEBUG=False`, random `SECRET_KEY`

**Right after first deploy:** log in at `https://<your-app>.onrender.com/admin/` and **change the default admin password**.

---

## ⚙️ Django Admin Panel

NanoTor Lab uses Django's powerful built-in admin at **http://127.0.0.1:8000/admin/**:

- **Users & Groups** — full user management out of the box
- **Activity Log** — every login, failed login, registration and logout is recorded locally
- Managed via the `nanotor/admin.py` registration (read-only ActivityLog for safety)
- The "Django Admin" link appears in the sidebar for staff users

---

## 🛠️ The 30 Tools

### 🔑 Passwords
| Tool | What it does |
|---|---|
| **Password Generator** | Cryptographically-secure random passwords, any length/complexity |
| **Password Strength Checker** | 0–100 score with entropy math, pattern checks & suggestions |
| **Breach Check (HIBP)** | Checks if a password appeared in known breaches — securely (k-anonymity) |

### 🧮 Hash & Crypto
| Tool | What it does |
|---|---|
| **Hash Generator** | MD5, SHA-1/2/3, BLAKE2, HMAC, bcrypt (+ bcrypt verify) |
| **Hash Identifier** | Detects hash type from length & format |
| **Hash Cracker** | Educational dictionary attack against weak unsalted hashes |
| **Caesar Cipher** | Encrypt/decrypt the classic shift cipher |
| **Vigenère Cipher** | Polyalphabetic keyword cipher |
| **AES-256 Encrypt / Decrypt** | Industry-standard AES-256-GCM with PBKDF2 key derivation |
| **Base64 / Hex / Binary / URL / Morse** | Encode & decode with one click |

### 🌐 Network
| Tool | What it does |
|---|---|
| **Live Location Trace** | Trace any IP/domain to its live location on an **interactive dark map** with ISP, ASN & coordinates |
| **Port Scanner** | Fast multithreaded TCP connect scan (custom ranges, service names) |
| **Ping** | ICMP reachability & latency |
| **Traceroute** | Maps the network path to a host |
| **DNS Lookup** | A / AAAA / MX / NS / TXT / CNAME / SOA records |
| **Subdomain Finder** | Enumerates subdomains with a 140+ entry wordlist |
| **IP Geolocation** | Country, city, ISP, coordinates (ip-api.com) |
| **WHOIS Lookup** | Domain registration records (raw port-43 query) |

### 🕸️ Web Security
| Tool | What it does |
|---|---|
| **HTTP Header Analyzer** | Full headers + security-header audit + cookie flags |
| **SSL Certificate Checker** | Expiry, issuer, cipher, TLS version, SANs |
| **Meta & Robots Analyzer** | Title, meta tags, robots.txt rules |
| **URL Extractor** | Internal & external links from a page |
| **Email Extractor** | Emails found on a page (authorized research only) |
| **Web Vulnerability Scanner** | Passive scan: security headers, cookie flags, exposed paths (`.git`, `.env`, backups, admin panels) |

### 🔍 OSINT
| Tool | What it does |
|---|---|
| **Image Metadata Extractor** | EXIF data + **GPS coordinates** from photos (privacy demo!) |
| **My Public IP** | Your IP as seen by the internet |

---

## 📜 Legal Pages

The platform ships with a complete **Terms & Conditions** page and a **Privacy Policy** page, accessible from the sidebar and footer. Highlights:

- **Terms:** educational use only, authorized-testing requirement, no warranty, limitation of liability, indemnification.
- **Privacy:** local-first by design — accounts & login activity stay in your local SQLite database; full transparency about the free third-party APIs used (ip-api.com, Have I Been Pwned k-anonymity, Leaflet/OpenStreetMap).

---

## 🎓 Cyber Academy (for Students)

A dedicated learning platform built for aspiring security professionals:

- **7 structured modules** → **12 lessons**
  1. 🛡️ Introduction to Cybersecurity
  2. 🌐 Networking Fundamentals
  3. 🔐 Cryptography
  4. 🌍 Web Application Security
  5. 🔍 OSINT & Reconnaissance
  6. ⚔️ Ethical Hacking & Pentesting
  7. 🚀 Security & Career Building
- **Quizzes after every lesson** — score 60%+ to complete
- **Progress tracking** stored locally in your browser
- **60+ term glossary** with search
- **6 CTF challenges** — solve them *using the suite's own tools*:
  - Decode the Flag (Base64)
  - Caesar's Secret
  - Binary Brains
  - Hash Cracker
  - Vigenère's Vault
  - Hidden Source (view-source lab)

---

## 🗂️ Project Structure

```
nanotor-lab/
├── manage.py                # Django entry point
├── requirements.txt
├── run.sh                   # One-command launcher
├── nanotor_project/         # Django project config (settings, urls, wsgi)
├── nanotor/                 # Django app
│   ├── views.py             # Function views for every page & tool
│   ├── urls.py              # URL routing
│   ├── models.py            # ActivityLog (admin audit trail)
│   ├── admin.py             # Django admin registrations
│   ├── tests.py             # Django test suite
│   └── management/commands/init_admin.py   # seeds superuser admin/admin
├── core/                    # Framework-agnostic tool engine
│   ├── password.py          #   generator, strength, HIBP breach check
│   ├── hashing.py           #   hash generation & identification
│   ├── crypto.py            #   caesar, vigenère, AES-256, encodings, morse
│   ├── network.py           #   port scan, ping, traceroute, DNS, WHOIS, geo
│   ├── web.py               #   headers, SSL, meta, extractors
│   ├── scanner.py           #   passive web vulnerability scanner
│   ├── osint.py             #   EXIF metadata extraction
│   ├── crack.py             #   educational hash cracker
│   ├── registry.py          #   tool metadata + handlers
│   └── render.py            #   structured output builder
├── data/                    # wordlists, glossary, lessons, CTF challenges
├── static/                  # css, js, logo
└── templates/               # Django templates
```

---

## 🔒 Privacy & Ethics

- All **crypto, hashing, and password logic runs 100% locally** on your machine.
- The breach checker uses **Have I Been Pwned's k-anonymity API** — only a 5-character hash prefix is sent; your full password never leaves your computer.
- Accounts live only in your local `db.sqlite3`; passwords are stored as salted hashes.
- Only the tools you explicitly run make network requests — and only to targets you specify.

> **⚠️ LEGAL NOTICE:** These tools are for education, defense, and **authorized** penetration testing. Scanning or testing any system without explicit written permission is illegal in most jurisdictions. By using this software you agree to use it responsibly, ethically, and lawfully. The author is not responsible for misuse.

---

## 🧰 Tech Stack

| Layer | Technology |
|---|---|
| Backend | Python 3, Django 5 |
| Admin | Django built-in admin + ActivityLog audit model |
| Auth | Django contrib.auth (register / login / logout) |
| Frontend | HTML5, CSS3, Vanilla JavaScript (no frameworks) |
| Cryptography | `cryptography` (AES-256-GCM, PBKDF2-SHA256), `bcrypt` |
| Networking | `socket`, `dnspython`, `requests` |
| OSINT | `Pillow` (EXIF) |
| APIs | ip-api.com, Have I Been Pwned, ipify (all free, no keys) |

---

## 🗺️ Roadmap

- [x] Django migration — server-rendered HTML tools
- [x] Django built-in admin panel
- [x] User accounts & activity log
- [ ] CLI edition of every tool
- [ ] PDF/HTML report export
- [ ] More CTFs (steganography, SQLi & XSS labs)
- [x] Live interactive location-trace map
- [x] Terms & Conditions / Privacy Policy pages
- [ ] Hindi + English UI

---

## 🧪 Tests

```bash
python manage.py test
```

Covers all pages, every tool POST, CTF flag verification, AES round-trip, and the full auth/admin flow (register, login, staff-only admin access, activity logging).

---

## 🤝 Contributing

Contributions are welcome! Fork the repo, create a feature branch, and open a pull request. Please keep the ethical-use spirit of the project intact.

1. Fork it
2. `git checkout -b feature/awesome-tool`
3. Commit your changes
4. Push & open a PR

---

## 👨‍💻 Author

**Abhay Soni** — Full Stack Developer & Cybersecurity Enthusiast · Founder of AbSoForge Studio

- 🌐 Portfolio: [absoforgestudio.pythonanywhere.com](https://absoforgestudio.pythonanywhere.com/)
- 🐙 GitHub: [github.com/AbSoForgeStudio](https://github.com/AbSoForgeStudio)
- ▶️ YouTube: [@mrbhayCodeX](https://www.youtube.com/@mrbhayCodeX)

---

## 📄 License

Distributed under the **MIT License**. See [LICENSE](LICENSE).

---

<div align="center">
  Made with ❤️ by <b>Abhay Soni (AbSoForge Studio)</b> for the cybersecurity community<br>
  <b>Practice legally. Learn deeply. Defend fearlessly.</b>
</div>
