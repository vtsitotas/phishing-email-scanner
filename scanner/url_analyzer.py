"""
URL extraction, expansion, and VirusTotal analysis.
"""

import re
import time
import logging
import requests
from urllib.parse import urlparse
from typing import List, Optional

URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "goo.gl", "t.co", "ow.ly", "is.gd",
    "buff.ly", "adf.ly", "short.link", "rb.gy", "cutt.ly", "tiny.cc",
    "shorturl.at", "snip.ly", "bl.ink", "rebrand.ly",
}

SUSPICIOUS_TLDS = {".tk", ".ml", ".ga", ".cf", ".gq", ".xyz", ".top", ".pw", ".cc", ".su"}

SAFE_DOMAINS = {
    "google.com", "gmail.com", "microsoft.com", "apple.com", "amazon.com",
    "github.com", "stackoverflow.com", "youtube.com", "linkedin.com",
    "twitter.com", "facebook.com", "instagram.com", "wikipedia.org",
}

SUSPICIOUS_KEYWORDS = {
    "login", "verify", "account", "secure", "update", "confirm", "password",
    "banking", "invoice", "payment", "suspend", "unlock", "validate", "urgent",
    "credential", "signin", "sign-in", "webmail", "support", "helpdesk",
}

URL_PATTERN = re.compile(r"https?://[^\s<>\"'{}|\\^`\[\]]+", re.IGNORECASE)
HREF_PATTERN = re.compile(r'href=["\']?(https?://[^"\'>\s]+)', re.IGNORECASE)


class URLAnalyzer:
    def __init__(self, config: dict):
        self.api_key = config["virustotal"]["api_key"]
        self.timeout = config["virustotal"].get("timeout", 30)
        self.base_url = "https://www.virustotal.com/api/v3"
        self.session = requests.Session()
        self.session.headers.update({"x-apikey": self.api_key})

    def extract_urls(self, text: str) -> List[str]:
        urls = set(URL_PATTERN.findall(text))
        urls.update(HREF_PATTERN.findall(text))
        # Strip trailing punctuation
        cleaned = set()
        for url in urls:
            url = url.rstrip(".,;:!?)\"'")
            cleaned.add(url)
        return list(cleaned)

    def is_safe_domain(self, url: str) -> bool:
        try:
            domain = urlparse(url).netloc.lower().lstrip("www.")
            return any(
                domain == safe or domain.endswith("." + safe)
                for safe in SAFE_DOMAINS
            )
        except Exception:
            return False

    def expand_url(self, url: str) -> str:
        """Follow redirects to expand shortened URLs."""
        try:
            domain = urlparse(url).netloc.lower()
            if any(short in domain for short in URL_SHORTENERS):
                resp = requests.head(url, allow_redirects=True, timeout=10)
                expanded = resp.url
                if expanded != url:
                    logging.info(f"Expanded {url} -> {expanded}")
                return expanded
        except Exception:
            pass
        return url

    def get_indicators(self, url: str) -> List[str]:
        indicators = []
        try:
            parsed = urlparse(url)
            domain = parsed.netloc.lower()
            path = parsed.path.lower() + "?" + parsed.query.lower()

            # IP address used as hostname
            if re.match(r"^\d{1,3}(\.\d{1,3}){3}(:\d+)?$", domain):
                indicators.append("ip_address_url")

            # Suspicious TLD
            for tld in SUSPICIOUS_TLDS:
                if domain.endswith(tld):
                    indicators.append(f"suspicious_tld:{tld}")

            # Excessive subdomains (e.g. secure.login.bank.evil.com)
            if domain.count(".") > 3:
                indicators.append("excessive_subdomains")

            # Unusually long URL
            if len(url) > 200:
                indicators.append("long_url")

            # URL shortener
            if any(short in domain for short in URL_SHORTENERS):
                indicators.append("url_shortener")

            # Punycode / IDN homograph
            if "xn--" in domain:
                indicators.append("punycode_domain")

            # Suspicious keywords in URL path/query
            for kw in SUSPICIOUS_KEYWORDS:
                if kw in path or kw in domain:
                    indicators.append(f"keyword:{kw}")

        except Exception as e:
            logging.debug(f"Indicator check error for {url}: {e}")

        return indicators

    def _vt_submit(self, url: str) -> Optional[str]:
        try:
            resp = self.session.post(
                f"{self.base_url}/urls",
                data={"url": url},
                timeout=self.timeout,
            )
            resp.raise_for_status()
            return resp.json()["data"]["id"]
        except Exception as e:
            logging.error(f"VT submit failed for {url}: {e}")
            return None

    def _vt_get_report(self, analysis_id: str, wait: int = 20) -> dict:
        time.sleep(wait)
        try:
            resp = self.session.get(
                f"{self.base_url}/analyses/{analysis_id}",
                timeout=self.timeout,
            )
            resp.raise_for_status()
            return resp.json()
        except Exception as e:
            logging.error(f"VT report fetch failed: {e}")
            return {}

    def analyze_url(self, url: str) -> dict:
        expanded = self.expand_url(url)
        indicators = self.get_indicators(expanded)

        result = {
            "original_url": url,
            "expanded_url": expanded,
            "was_shortened": url != expanded,
            "indicators": indicators,
            "vt_stats": {},
            "malicious": False,
        }

        if self.is_safe_domain(expanded):
            return result

        analysis_id = self._vt_submit(expanded)
        if analysis_id:
            report = self._vt_get_report(analysis_id)
            stats = (
                report.get("data", {})
                .get("attributes", {})
                .get("stats", {})
            )
            result["vt_stats"] = stats
            result["malicious"] = stats.get("malicious", 0) > 0

        return result

    def analyze_all(self, urls: List[str]) -> List[dict]:
        results = []
        for url in urls:
            if self.is_safe_domain(url):
                continue
            results.append(self.analyze_url(url))
            # Respect free-tier rate limit: 4 requests/min
            time.sleep(16)
        return results
