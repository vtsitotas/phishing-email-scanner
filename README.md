# Phishing Email Scanner

An automated phishing email detection system with two independent implementations:

- **Python tool** — IMAP-based scanner with VirusTotal integration, email header authentication checks (SPF/DKIM/DMARC), attachment analysis, a weighted risk scoring engine, HTML reports, and alert delivery via email or Slack/Discord webhook.
- **n8n workflow** — No-code automation for Gmail with URL shortener expansion, header auth parsing, risk scoring, multi-channel alerts, and Google Sheets logging.

---

## Features

| Feature | Python | n8n |
|---|:---:|:---:|
| IMAP email monitoring | ✅ | — |
| Gmail integration | — | ✅ |
| URL extraction (plain text + HTML) | ✅ | ✅ |
| URL shortener expansion | ✅ | ✅ |
| VirusTotal URL scan | ✅ | ✅ |
| Attachment hash lookup (VT) | ✅ | — |
| SPF / DKIM / DMARC checks | ✅ | ✅ |
| Display name spoofing detection | ✅ | ✅ |
| Reply-To mismatch detection | ✅ | ✅ |
| Weighted risk score (0–100) | ✅ | ✅ |
| Risk levels: LOW / MEDIUM / HIGH / CRITICAL | ✅ | ✅ |
| HTML scan report | ✅ | — |
| Email alert | ✅ | ✅ |
| Slack / Discord webhook | ✅ | ✅ |
| SQLite scan history | ✅ | — |
| Google Sheets logging | — | ✅ |
| Docker support | ✅ | — |

---

## Architecture

```
Python Tool
───────────────────────────────────────────────────────────────
Email (IMAP)
  └─► email_monitor.py       Poll inbox, parse headers/body/attachments
        ├─► url_analyzer.py       Extract URLs, expand shorteners, VT lookup
        ├─► header_checker.py     SPF / DKIM / DMARC / spoofing checks
        └─► attachment_scanner.py Hash files, VirusTotal file reputation
              └─► scoring_engine.py   Weighted risk score (0–100)
                    └─► reporter.py       HTML report + email/webhook alerts
                          └─► db/threats.db  SQLite scan history

n8n Workflow
───────────────────────────────────────────────────────────────
Gmail Trigger → Extract & Enrich URLs → Expand Short URL
  → Merge Expanded URL → VT Submit → Wait 20s → Build VT ID
  → VT Get Report → Calculate Risk Score → If Score >= 21?
      ├─ TRUE  → Gmail Alert + Webhook Alert + Google Sheets (threats)
      └─ FALSE → Google Sheets (clean log)
```

---

## Python Tool

### Requirements

- Python 3.9+
- Gmail account with [IMAP enabled](https://support.google.com/mail/answer/7126229)
- [Gmail App Password](https://myaccount.google.com/apppasswords) (not your main account password)
- Free [VirusTotal API key](https://www.virustotal.com/gui/join-us)

### Installation

```bash
git clone https://github.com/vtsitotas/phishing-email-scanner.git
cd phishing-email-scanner

pip install -r requirements.txt

cp config.yaml.example config.yaml
# Edit config.yaml with your credentials
```

### Configuration

```yaml
email:
  imap_host: imap.gmail.com
  username: your_email@gmail.com
  password: your_app_password        # Gmail App Password

virustotal:
  api_key: YOUR_VT_API_KEY

alerts:
  min_score: 20                      # Minimum score to trigger alerts/reports
  email:
    enabled: true
    smtp_host: smtp.gmail.com
    sender: your_email@gmail.com
    password: your_app_password
    recipient: alerts@yourdomain.com
  webhook:
    enabled: false
    url: https://hooks.slack.com/services/...   # or Discord webhook URL
```

> `config.yaml` is in `.gitignore` — never commit it.

### Usage

```bash
# Monitor inbox continuously (Ctrl+C to stop)
python main.py

# Scan all current unread emails once and exit
python main.py --once

# Use a different config file
python main.py --config /path/to/my.yaml

# Override alert score threshold
python main.py --min-score 30
```

### Docker

```bash
cp config.yaml.example config.yaml
# Edit config.yaml

docker compose up -d       # Run as background service
docker compose logs -f     # Follow logs
```

### Output

Each email that meets the score threshold generates:
- Terminal + `scanner.log` log line
- HTML report in `reports/scan_YYYYMMDD_HHMMSS.html`
- Email alert and/or Slack/Discord notification
- A row in `db/threats.db` (SQLite — all emails are logged regardless of score)

---

## n8n Workflow

### Requirements

- [n8n](https://n8n.io/) (self-hosted or cloud)
- Gmail OAuth2 credentials configured in n8n
- VirusTotal API key
- (Optional) Google Sheets OAuth2 for logging

### Setup

1. In n8n go to **Workflows → Import** and upload `Phishing_Email_Scanner.json`
2. Replace all placeholders in the workflow:

| Placeholder | Node | Replace with |
|---|---|---|
| `YOUR_VT_API_KEY` | VT – Submit URL | Your VirusTotal API key |
| `YOUR_VT_API_KEY` | VT – Get Report | Same key |
| `YOUR_ALERT_EMAIL@gmail.com` | Gmail – Send Alert | Your email address |
| `YOUR_SLACK_OR_DISCORD_WEBHOOK_URL` | Webhook Alert | Your webhook URL (or disable) |
| `YOUR_GOOGLE_SHEET_ID` | Log to Google Sheets | Your Sheet ID (or remove node) |

3. Connect Gmail and (optionally) Google Sheets credentials
4. Click **Activate**

### What changed vs the original

| Before | After |
|---|---|
| 7 nodes | 14 nodes |
| Google/Gmail safe domains only | 20+ safe domains |
| Basic keyword detection (10 keywords) | 20 keywords + TLD/IP/subdomain/punycode checks |
| No header authentication | SPF/DKIM/DMARC parsing + spoofing detection |
| No URL expansion | URL shortener expansion via HTTP redirect |
| `malicious > 0` binary trigger | Weighted risk score (0–100), alert if score ≥ 21 |
| Email alert only | Email + Slack/Discord webhook |
| No logging | Google Sheets log (all emails) |

---

## Risk Scoring

Both implementations use the same weighted scoring model:

| Signal | Score |
|---|---|
| VirusTotal malicious attachment | +50 |
| VirusTotal malicious URL | +40 |
| Dangerous file attachment (.exe, .ps1, etc.) | +30 |
| Display name brand spoofing | +25 |
| Punycode / IDN homograph domain | +25 |
| Reply-To domain mismatch | +20 |
| IP address used as URL host | +20 |
| SPF check failed | +15 |
| DKIM signature failed | +15 |
| Suspicious TLD (.tk, .ml, .xyz, etc.) | +15 |
| From / Return-Path mismatch | +15 |
| Suspicious file attachment (.zip, .doc, etc.) | +10 |
| Excessive subdomains in URL | +10 |
| DMARC policy failed | +10 |
| URL shortener detected | +5 |
| Phishing keyword in URL | +5 per keyword |
| Unusually long URL | +5 |

Score is capped at 100.

| Range | Level |
|---|---|
| 81–100 | CRITICAL |
| 51–80 | HIGH |
| 21–50 | MEDIUM |
| 0–20 | LOW |

---

## Testing

Send yourself a test email from a **different** account with a known malicious URL in the body. The scanner will extract, score, and report on it within one polling cycle.

> Never test with real phishing emails outside a controlled lab environment.

---

## Legal Notice

This tool is for **authorized defensive use only** — monitoring your own inbox or systems you have explicit written permission to monitor. Do not use against inboxes or infrastructure you do not own.

---

## License

MIT
