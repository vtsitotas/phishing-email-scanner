"""
Risk scoring engine.
Aggregates results from all analyzers into a single risk score (0-100).
"""

from typing import List


WEIGHTS = {
    "vt_malicious_url": 40,
    "vt_malicious_attachment": 50,
    "spf_fail": 15,
    "dkim_fail": 15,
    "dmarc_fail": 10,
    "reply_to_mismatch": 20,
    "display_name_spoofing": 25,
    "from_return_path_mismatch": 15,
    "dangerous_attachment": 30,
    "suspicious_attachment": 10,
    "url_shortener": 5,
    "suspicious_tld": 15,
    "ip_address_url": 20,
    "excessive_subdomains": 10,
    "long_url": 5,
    "keyword_match": 5,
    "punycode_domain": 25,
}

RISK_LEVELS = [
    (81, 100, "CRITICAL", "#dc3545"),
    (51,  80, "HIGH",     "#fd7e14"),
    (21,  50, "MEDIUM",   "#ffc107"),
    (0,   20, "LOW",      "#28a745"),
]


def _risk_level(score: int):
    for low, high, label, color in RISK_LEVELS:
        if low <= score <= high:
            return label, color
    return "UNKNOWN", "#6c757d"


class ScoringEngine:
    def score(self, analysis: dict) -> dict:
        total = 0
        triggered: List[str] = []

        # --- URL results ---
        for url_result in analysis.get("url_results", []):
            if url_result.get("malicious"):
                total += WEIGHTS["vt_malicious_url"]
                triggered.append(
                    f"Malicious URL: {url_result['original_url'][:60]}"
                )

            for indicator in url_result.get("indicators", []):
                if "url_shortener" in indicator:
                    total += WEIGHTS["url_shortener"]
                    triggered.append("URL shortener detected")
                elif indicator.startswith("suspicious_tld"):
                    total += WEIGHTS["suspicious_tld"]
                    triggered.append(f"Suspicious TLD: {indicator.split(':')[-1]}")
                elif indicator == "ip_address_url":
                    total += WEIGHTS["ip_address_url"]
                    triggered.append("IP address used as URL host")
                elif indicator == "excessive_subdomains":
                    total += WEIGHTS["excessive_subdomains"]
                    triggered.append("Excessive subdomains in URL")
                elif indicator == "long_url":
                    total += WEIGHTS["long_url"]
                    triggered.append("Unusually long URL")
                elif indicator == "punycode_domain":
                    total += WEIGHTS["punycode_domain"]
                    triggered.append("Punycode/IDN homograph domain")
                elif indicator.startswith("keyword:"):
                    total += WEIGHTS["keyword_match"]
                    triggered.append(f"Phishing keyword in URL: {indicator.split(':')[-1]}")

        # --- Header results ---
        h = analysis.get("header_result", {})
        if h:
            if not h.get("spf", {}).get("pass"):
                total += WEIGHTS["spf_fail"]
                triggered.append("SPF check failed or missing")
            if not h.get("dkim", {}).get("pass"):
                total += WEIGHTS["dkim_fail"]
                triggered.append("DKIM signature failed or missing")
            if not h.get("dmarc", {}).get("pass"):
                total += WEIGHTS["dmarc_fail"]
                triggered.append("DMARC policy check failed or missing")
            if h.get("reply_to_mismatch"):
                total += WEIGHTS["reply_to_mismatch"]
                triggered.append("Reply-To domain differs from From domain")
            if h.get("display_name_spoofing"):
                total += WEIGHTS["display_name_spoofing"]
                triggered.append("Display name brand spoofing detected")
            if h.get("from_return_path_mismatch"):
                total += WEIGHTS["from_return_path_mismatch"]
                triggered.append("From and Return-Path domains differ")

        # --- Attachment results ---
        for att in analysis.get("attachment_results", []):
            if att.get("vt_result", {}).get("malicious", 0) > 0:
                total += WEIGHTS["vt_malicious_attachment"]
                triggered.append(f"Malicious attachment: {att.get('filename', 'unknown')}")
            elif att.get("extension_check", {}).get("dangerous"):
                total += WEIGHTS["dangerous_attachment"]
                triggered.append(f"Dangerous file type: {att.get('filename', 'unknown')}")
            elif att.get("extension_check", {}).get("suspicious"):
                total += WEIGHTS["suspicious_attachment"]
                triggered.append(f"Suspicious file type: {att.get('filename', 'unknown')}")

        total = min(total, 100)
        risk_label, risk_color = _risk_level(total)

        return {
            "score": total,
            "risk_level": risk_label,
            "risk_color": risk_color,
            "triggered_rules": list(dict.fromkeys(triggered)),  # deduplicated, order preserved
        }
