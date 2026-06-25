# 🛡 Phishing Website Detection Tool
**32-Rule Cybersecurity Scanner — v2.0**

A Python tool that analyzes any URL and tells you whether it is **SAFE**, **SUSPICIOUS**, or **PHISHING** — using 32 detection rules across three categories.

---

## 📁 Files

| File | Purpose |
|------|---------|
| `phishing_detector.py` | Detection engine — all 32 rules and scoring logic |
| `main.py` | Terminal interface — run this file |
| `requirements.txt` | Python dependencies |

---

## ⚡ Setup

```bash
pip install -r requirements.txt
python main.py
```

---

## 🎯 Risk Scoring

Each rule adds points to a score from **0 to 100**.

| Score | Verdict |
|-------|---------|
| 0 – 30 | ✅ SAFE |
| 31 – 70 | ⚠️ SUSPICIOUS |
| 71 – 100 | 🚨 PHISHING |

---

## 🚀 Run Modes

| Command | Mode | Rules Used |
|---------|------|------------|
| `python main.py` | Interactive — type URLs one by one | All 32 |
| `python main.py <url>` | Scan a URL directly | All 32 |
| `python main.py --fast` | Fast scan — no web requests | Rules 1–14 only |

---

## 🔍 The 32 Detection Rules

### Section 1 — URL Rules (1–14)
Analyze the URL string itself. Run instantly in all modes.

| # | Rule | Risk Points |
|---|------|-------------|
| 1 | No HTTPS — site uses unencrypted HTTP | +20 |
| 2 | IP address used instead of a domain name | +35 |
| 3 | URL is unusually long (over 100 characters) | up to +20 |
| 4 | URL shortening service detected (bit.ly, tinyurl, etc.) | +30 |
| 5 | Suspicious TLD (.tk, .xyz, .top, .click, .loan, etc.) | +15 |
| 6 | Phishing keywords in URL (login, verify, secure, account…) | up to +25 |
| 7 | Typosquatting — brand name embedded in wrong domain | +25 |
| 8 | Excessive subdomains (too many levels deep) | +15 |
| 9 | Suspicious special characters (@, excessive %, many hyphens) | up to +25 |
| 10 | Random-looking subdomain (hex string or low vowel ratio) | up to +20 |
| 11 | Homograph attack — Unicode characters spoofing Latin letters | up to +35 |
| 12 | Non-standard port number (8080, 8443, 9090, etc.) | up to +20 |
| 13 | Excessive HTTP redirects (2 or more hops to reach destination) | up to +25 |
| 14 | High-entropy domain — statistically random-looking domain name | +20 |

---

### Section 2 — Domain / DNS Rules (15–21)
Perform network lookups: WHOIS, DNS, and SSL checks. Run in deep mode only.

| # | Rule | Risk Points |
|---|------|-------------|
| 15 | Domain is newly registered (under 180 days old) | up to +30 |
| 16 | Domain found on Spamhaus reputation blacklist | +35 |
| 17 | Domain matches known phishing blacklist | +40 |
| 18 | WHOIS data missing or suspicious (no registrar, no dates) | up to +25 |
| 19 | DNS record issues — domain does not resolve | +20 |
| 20 | Fast-flux detected — domain resolves to many different IPs | up to +25 |
| 21 | SSL certificate is invalid, self-signed, or expired | up to +30 |

---

### Section 3 — Web Content Rules (22–32)
Fetch and inspect the live webpage HTML and JavaScript. Run in deep mode only.

| # | Rule | Risk Points |
|---|------|-------------|
| 22 | Password input field detected on page | +20 |
| 23 | Login or authentication form detected | +20 |
| 24 | Form submits data to an external domain | +35 |
| 25 | Suspicious or excessive hidden input fields | up to +15 |
| 26 | Suspicious JavaScript (forced redirects, credential access) | up to +25 |
| 27 | Hidden or excessive iframes on the page | up to +25 |
| 28 | Popup credential request detected | +20 |
| 29 | Page references a trusted brand but domain does not match | +25 |
| 30 | Favicon loaded from an external suspicious domain | +15 |
| 31 | Many external JS/CSS resources from unknown hosts | up to +20 |
| 32 | Obfuscated JavaScript detected (eval, atob, fromCharCode…) | up to +30 |

---

## 📦 Dependencies

| Package | Used for |
|---------|---------|
| `requests` | Fetching pages and following redirects (Rules 13, 22–32) |
| `beautifulsoup4` | Parsing HTML content (Rules 22–32) |
| `python-whois` | Domain age and WHOIS lookups (Rules 15, 18) |
| `pytest` | Running tests (optional, development only) |

> The tool works with zero dependencies for Rules 1–12 and 14.

---

## ⚠️ Disclaimer

This tool is for **educational and defensive purposes** only. It does not guarantee 100% accuracy — always exercise caution with unfamiliar links regardless of scan results.
