"""
Reporting module.
Handles SQLite logging, HTML report generation, email alerts, and webhook notifications.
"""

import os
import json
import sqlite3
import smtplib
import logging
import requests
from datetime import datetime
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart


DB_SCHEMA = """
CREATE TABLE IF NOT EXISTS scan_results (
    id                   INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp            TEXT NOT NULL,
    sender               TEXT,
    subject              TEXT,
    risk_score           INTEGER,
    risk_level           TEXT,
    triggered_rules      TEXT,
    url_count            INTEGER,
    malicious_urls       INTEGER,
    attachment_count     INTEGER,
    malicious_attachments INTEGER,
    spf_pass             INTEGER,
    dkim_pass            INTEGER,
    dmarc_pass           INTEGER,
    report_path          TEXT,
    full_report          TEXT
);
"""


class Reporter:
    def __init__(self, config: dict, db_path: str = "db/threats.db"):
        self.config = config
        self.db_path = db_path
        os.makedirs(os.path.dirname(db_path), exist_ok=True)
        self._init_db()

    def _init_db(self):
        with sqlite3.connect(self.db_path) as conn:
            conn.execute(DB_SCHEMA)

    # ------------------------------------------------------------------
    # Database logging
    # ------------------------------------------------------------------

    def log_to_db(self, email_data: dict, analysis: dict, score_result: dict, report_path: str = ""):
        h = analysis.get("header_result", {})
        urls = analysis.get("url_results", [])
        atts = analysis.get("attachment_results", [])

        with sqlite3.connect(self.db_path) as conn:
            conn.execute(
                """INSERT INTO scan_results (
                    timestamp, sender, subject, risk_score, risk_level,
                    triggered_rules, url_count, malicious_urls,
                    attachment_count, malicious_attachments,
                    spf_pass, dkim_pass, dmarc_pass, report_path, full_report
                ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (
                    datetime.utcnow().isoformat(),
                    email_data.get("sender", ""),
                    email_data.get("subject", ""),
                    score_result["score"],
                    score_result["risk_level"],
                    json.dumps(score_result["triggered_rules"]),
                    len(urls),
                    sum(1 for u in urls if u.get("malicious")),
                    len(atts),
                    sum(1 for a in atts if a.get("malicious")),
                    int(h.get("spf", {}).get("pass", False)),
                    int(h.get("dkim", {}).get("pass", False)),
                    int(h.get("dmarc", {}).get("pass", False)),
                    report_path,
                    json.dumps(analysis),
                ),
            )

    # ------------------------------------------------------------------
    # HTML report generation
    # ------------------------------------------------------------------

    @staticmethod
    def defang(url: str) -> str:
        return url.replace("http", "hxxp").replace(".", "[.]")

    def _url_rows(self, url_results: list) -> str:
        rows = ""
        for u in url_results:
            status = '<span style="color:#dc3545">&#x2716; MALICIOUS</span>' if u.get("malicious") else '<span style="color:#28a745">&#x2714; CLEAN</span>'
            vt = u.get("vt_stats", {})
            total_engines = sum(vt.values()) if vt else 0
            vt_score = f"{vt.get('malicious', 0)}/{total_engines}" if total_engines else "N/A"
            indicators = ", ".join(u.get("indicators", [])) or "—"
            rows += f"""
            <tr>
              <td style="font-family:monospace;font-size:11px;word-break:break-all">{self.defang(u['original_url'])}</td>
              <td style="text-align:center">{status}</td>
              <td style="text-align:center">{vt_score}</td>
              <td style="font-size:12px">{indicators}</td>
            </tr>"""
        return rows

    def _att_rows(self, att_results: list) -> str:
        rows = ""
        for a in att_results:
            status = '<span style="color:#dc3545">&#x2716; MALICIOUS</span>' if a.get("malicious") else '<span style="color:#28a745">&#x2714; CLEAN</span>'
            sha256 = a.get("hashes", {}).get("sha256", "N/A")
            ext = a.get("extension_check", {}).get("extension", "—")
            size = f"{a.get('size_bytes', 0):,} bytes"
            rows += f"""
            <tr>
              <td>{a.get('filename', 'unknown')}</td>
              <td style="text-align:center">{status}</td>
              <td style="font-family:monospace;font-size:11px">{sha256[:32]}…</td>
              <td style="text-align:center">{ext}</td>
              <td style="text-align:center">{size}</td>
            </tr>"""
        return rows

    def generate_html_report(self, email_data: dict, analysis: dict, score_result: dict) -> str:
        h = analysis.get("header_result", {})
        urls = analysis.get("url_results", [])
        atts = analysis.get("attachment_results", [])
        spf = h.get("spf", {})
        dkim = h.get("dkim", {})
        dmarc = h.get("dmarc", {})

        def auth_icon(passed): return "&#x2714; PASS" if passed else "&#x2716; FAIL"
        def flag_icon(val): return "&#x26A0; YES" if val else "&#x2714; NO"

        rules_li = "".join(f"<li>{r}</li>" for r in score_result.get("triggered_rules", []))
        rules_section = f"<ul>{rules_li}</ul>" if rules_li else "<p>No rules triggered.</p>"

        url_section = ""
        if urls:
            url_section = f"""
            <h2>URLs Analyzed ({len(urls)})</h2>
            <table style="width:100%;border-collapse:collapse;border:1px solid #ddd;font-size:13px">
              <tr style="background:#f2f2f2">
                <th style="padding:8px;text-align:left">URL</th>
                <th style="padding:8px">Status</th>
                <th style="padding:8px">VT Score</th>
                <th style="padding:8px;text-align:left">Indicators</th>
              </tr>
              {self._url_rows(urls)}
            </table>"""

        att_section = ""
        if atts:
            att_section = f"""
            <h2>Attachments ({len(atts)})</h2>
            <table style="width:100%;border-collapse:collapse;border:1px solid #ddd;font-size:13px">
              <tr style="background:#f2f2f2">
                <th style="padding:8px;text-align:left">Filename</th>
                <th style="padding:8px">Status</th>
                <th style="padding:8px;text-align:left">SHA-256 (truncated)</th>
                <th style="padding:8px">Extension</th>
                <th style="padding:8px">Size</th>
              </tr>
              {self._att_rows(atts)}
            </table>"""

        return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <title>Phishing Scan Report</title>
</head>
<body style="font-family:Arial,sans-serif;background:#f0f2f5;margin:0;padding:20px">
  <div style="max-width:960px;margin:0 auto;background:white;border-radius:10px;padding:35px;box-shadow:0 2px 12px rgba(0,0,0,0.12)">

    <h1 style="color:#222;border-bottom:3px solid #eee;padding-bottom:15px;margin-top:0">
      Phishing Email Scan Report
    </h1>

    <div style="background:{score_result['risk_color']};color:white;padding:22px;border-radius:8px;text-align:center;margin-bottom:28px">
      <div style="font-size:14px;text-transform:uppercase;letter-spacing:2px;opacity:0.9">Risk Level</div>
      <div style="font-size:36px;font-weight:bold;margin:6px 0">{score_result['risk_level']}</div>
      <div style="font-size:18px;opacity:0.9">Score: {score_result['score']} / 100</div>
    </div>

    <h2>Email Details</h2>
    <table style="width:100%;border-collapse:collapse;font-size:14px">
      <tr style="border-bottom:1px solid #eee"><td style="padding:9px;font-weight:bold;width:160px;color:#555">From</td><td style="padding:9px">{email_data.get('sender','')}</td></tr>
      <tr style="border-bottom:1px solid #eee;background:#fafafa"><td style="padding:9px;font-weight:bold;color:#555">Subject</td><td style="padding:9px">{email_data.get('subject','')}</td></tr>
      <tr style="border-bottom:1px solid #eee"><td style="padding:9px;font-weight:bold;color:#555">Scanned at</td><td style="padding:9px">{datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S UTC')}</td></tr>
    </table>

    <h2>Authentication Results</h2>
    <table style="width:100%;border-collapse:collapse;border:1px solid #ddd;font-size:14px">
      <tr style="background:#f2f2f2">
        <th style="padding:10px;text-align:left">Check</th>
        <th style="padding:10px">Result</th>
        <th style="padding:10px">Value</th>
      </tr>
      <tr style="border-bottom:1px solid #eee">
        <td style="padding:9px">SPF</td>
        <td style="text-align:center;color:{'#28a745' if spf.get('pass') else '#dc3545'}">{auth_icon(spf.get('pass'))}</td>
        <td style="text-align:center;font-family:monospace">{spf.get('value','not found')}</td>
      </tr>
      <tr style="border-bottom:1px solid #eee;background:#fafafa">
        <td style="padding:9px">DKIM</td>
        <td style="text-align:center;color:{'#28a745' if dkim.get('pass') else '#dc3545'}">{auth_icon(dkim.get('pass'))}</td>
        <td style="text-align:center;font-family:monospace">{dkim.get('value','not found')}</td>
      </tr>
      <tr style="border-bottom:1px solid #eee">
        <td style="padding:9px">DMARC</td>
        <td style="text-align:center;color:{'#28a745' if dmarc.get('pass') else '#dc3545'}">{auth_icon(dmarc.get('pass'))}</td>
        <td style="text-align:center;font-family:monospace">{dmarc.get('value','not found')}</td>
      </tr>
      <tr style="border-bottom:1px solid #eee;background:#fafafa">
        <td style="padding:9px">Reply-To Mismatch</td>
        <td style="text-align:center;color:{'#fd7e14' if h.get('reply_to_mismatch') else '#28a745'}">{flag_icon(h.get('reply_to_mismatch'))}</td>
        <td></td>
      </tr>
      <tr>
        <td style="padding:9px">Display Name Spoofing</td>
        <td style="text-align:center;color:{'#fd7e14' if h.get('display_name_spoofing') else '#28a745'}">{flag_icon(h.get('display_name_spoofing'))}</td>
        <td></td>
      </tr>
    </table>

    {url_section}
    {att_section}

    <h2>Triggered Detection Rules</h2>
    {rules_section}

    <hr style="margin-top:35px;border:none;border-top:1px solid #eee">
    <p style="color:#aaa;font-size:12px;text-align:center;margin-bottom:0">
      Generated by <strong>Phishing Email Scanner</strong> &mdash; {datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S UTC')}
    </p>
  </div>
</body>
</html>"""

    # ------------------------------------------------------------------
    # Alert delivery
    # ------------------------------------------------------------------

    def send_email_alert(self, html: str, email_data: dict, score_result: dict):
        cfg = self.config.get("alerts", {}).get("email", {})
        if not cfg.get("enabled"):
            return
        try:
            msg = MIMEMultipart("alternative")
            msg["Subject"] = f"[{score_result['risk_level']}] Phishing Alert: {email_data.get('subject','')[:60]}"
            msg["From"] = cfg["sender"]
            msg["To"] = cfg["recipient"]
            msg.attach(MIMEText(html, "html"))
            with smtplib.SMTP_SSL(cfg["smtp_host"], cfg.get("smtp_port", 465)) as srv:
                srv.login(cfg["sender"], cfg["password"])
                srv.send_message(msg)
            logging.info("Email alert sent.")
        except Exception as e:
            logging.error(f"Email alert failed: {e}")

    def send_webhook_alert(self, email_data: dict, score_result: dict):
        cfg = self.config.get("alerts", {}).get("webhook", {})
        if not cfg.get("enabled") or not cfg.get("url"):
            return
        payload = {
            "text": f"*[{score_result['risk_level']}] Phishing Email Detected*\nScore: {score_result['score']}/100",
            "attachments": [
                {
                    "color": score_result["risk_color"].lstrip("#"),
                    "fields": [
                        {"title": "From",        "value": email_data.get("sender", ""),  "short": True},
                        {"title": "Subject",     "value": email_data.get("subject", ""), "short": True},
                        {"title": "Risk Score",  "value": f"{score_result['score']}/100","short": True},
                        {"title": "Rules Hit",   "value": "\n".join(score_result.get("triggered_rules", [])), "short": False},
                    ],
                }
            ],
        }
        try:
            requests.post(cfg["url"], json=payload, timeout=10)
            logging.info("Webhook alert sent.")
        except Exception as e:
            logging.error(f"Webhook alert failed: {e}")

    # ------------------------------------------------------------------
    # Main entry point
    # ------------------------------------------------------------------

    def report(self, email_data: dict, analysis: dict, score_result: dict, min_score: int = 20):
        report_path = ""
        if score_result["score"] >= min_score:
            html = self.generate_html_report(email_data, analysis, score_result)
            os.makedirs("reports", exist_ok=True)
            ts = datetime.utcnow().strftime("%Y%m%d_%H%M%S")
            report_path = f"reports/scan_{ts}.html"
            with open(report_path, "w", encoding="utf-8") as f:
                f.write(html)
            logging.info(f"Report saved: {report_path}")

            self.send_email_alert(html, email_data, score_result)
            self.send_webhook_alert(email_data, score_result)

        self.log_to_db(email_data, analysis, score_result, report_path)
