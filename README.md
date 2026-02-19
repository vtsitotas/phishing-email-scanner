# 🔍 Phishing Email Scanner — n8n Workflow

An automated phishing detection bot that monitors your Gmail inbox, scans every link using VirusTotal, and sends you an alert email if anything malicious is found. Runs 24/7 passively with no manual intervention needed.

---

## How It Works

```
New email arrives in Gmail
        ↓
Extract all URLs from the email body
        ↓
Submit each URL to VirusTotal
        ↓
Wait 15 seconds for scan to complete
        ↓
Fetch the VirusTotal report
        ↓
If malicious → Send alert email to you
If clean → Do nothing
```

---

## Features

- ✅ Scans every incoming email automatically every minute
- ✅ Extracts all URLs from email body
- ✅ Skips your own sent emails
- ✅ Defangs malicious URLs in alerts (so you can't accidentally click them)
- ✅ Shows how many VirusTotal engines flagged the link
- ✅ Pre-flags suspicious keywords (login, verify, password, etc.)
- ✅ Filters out known safe domains (Google, Gmail, etc.)
- ✅ Clean HTML alert email with full context

---

## Requirements

| Tool | Purpose | Free? |
|---|---|---|
| [n8n](https://n8n.io) | Workflow automation host | ✅ Self-hosted or cloud trial |
| [VirusTotal API](https://virustotal.com) | URL scanning | ✅ Free tier (4 req/min) |
| Gmail Account | Inbox to monitor + send alerts | ✅ Free |
| Google Cloud Project | OAuth2 for Gmail access | ✅ Free |

---

## Setup Instructions

### Step 1 — Get a VirusTotal API Key

1. Go to [virustotal.com](https://virustotal.com) and create a free account
2. Click your profile icon → **API Key**
3. Copy your key

---

### Step 2 — Set Up Gmail OAuth2 in Google Cloud

1. Go to [console.cloud.google.com](https://console.cloud.google.com)
2. Create a new project (e.g. `n8n Phishing Bot`)
3. Go to **APIs & Services → Library** → search `Gmail API` → **Enable**
4. Go to **APIs & Services → OAuth Consent Screen**
   - Choose **External** → fill in app name and your email → Save
   - Scroll to **Test Users** → add your Gmail address
5. Go to **APIs & Services → Credentials → + Create Credentials → OAuth Client ID**
   - Application type: **Web application**
   - Authorized redirect URI: `http://localhost:5678/rest/oauth2-credential/callback`
   - Authorized JavaScript origin: `http://localhost:5678`
   - Click **Create** → copy the **Client ID** and **Client Secret**

---

### Step 3 — Import the Workflow into n8n

1. Open n8n (`http://localhost:5678`)
2. Click **+** to create a new workflow
3. Click the **⋮ menu** (top right) → **Import from JSON**
4. Paste the contents of `Phishing_Email_Scanner.json`
5. Click **Save**

---

### Step 4 — Connect Gmail Credential

1. Go to **Settings → Credentials → Add Credential → Gmail OAuth2**
2. Paste your **Client ID** and **Client Secret** from Step 2
3. Click **Save** then **Connect** → sign in with your Google account
4. Back in the workflow, open the **Gmail Trigger** node → select your credential
5. Do the same for the **Gmail – Send Alert** node

---

### Step 5 — Add Your VirusTotal API Key

1. Open the **VT – Submit URL** node → find the `x-apikey` header → paste your key
2. Do the same for the **VT – Get Report** node

---

### Step 6 — Set Your Alert Email

1. Open the **Gmail – Send Alert** node
2. Change `YOUR_ALERT_EMAIL@gmail.com` to the email you want alerts sent to

---

### Step 7 — Activate

Toggle the workflow to **Active** (top right switch). The bot is now running passively and will scan every new email automatically.

---

## Testing

Send yourself a test email from a **different** email account containing this URL in the body:

```
http://malware.wicar.org/data/eicar.com
```

Within 60 seconds you should receive an alert email like this:

> ⚠️ **Malicious Link Detected**
> | Field | Value |
> |---|---|
> | Malicious URL | `hxxp://malware[.]wicar[.]org/data/eicar.com` |
> | Email From | sender@example.com |
> | Engines Flagged | 16 / 94 |

---

## Important Notes

- **Keep n8n running** — if you're self-hosting, the bot only works while n8n is running. Consider [n8n Cloud](https://app.n8n.cloud) for 24/7 uptime without keeping your PC on
- **VirusTotal free tier** allows 4 requests per minute — fine for personal email volume
- **Send test emails from a different account** — the bot skips emails with the SENT label so self-sent tests won't trigger it
- **Never commit your API keys** — the JSON in this repo uses placeholders for all secrets

---

## Placeholders to Replace After Importing

| Placeholder | Where | What to put |
|---|---|---|
| `YOUR_VT_API_KEY` | VT – Submit URL node | Your VirusTotal API key |
| `YOUR_VT_API_KEY` | VT – Get Report node | Same VirusTotal API key |
| `YOUR_ALERT_EMAIL@gmail.com` | Gmail – Send Alert node | Your email address |
| Gmail credential | Gmail Trigger + Send Alert nodes | Connect via OAuth2 |

---

## License

MIT — free to use, modify, and share.
