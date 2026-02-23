"""
Email header authentication checker.
Validates SPF, DKIM, DMARC and detects sender spoofing.
"""

import re
import logging
from typing import Optional


KNOWN_BRANDS = {
    "google", "microsoft", "apple", "amazon", "paypal", "facebook",
    "instagram", "twitter", "netflix", "dropbox", "linkedin", "bank",
    "chase", "wellsfargo", "citibank", "barclays", "hsbc", "dhl", "fedex",
    "ups", "usps", "irs", "gov",
}


class HeaderChecker:
    def check_spf(self, headers: dict) -> dict:
        result = {"present": False, "pass": False, "value": None}

        auth = headers.get("Authentication-Results", "")
        m = re.search(r"\bspf=(\w+)", auth, re.IGNORECASE)
        if m:
            result["present"] = True
            result["value"] = m.group(1).lower()
            result["pass"] = result["value"] == "pass"
            return result

        received_spf = headers.get("Received-SPF", "")
        if received_spf:
            result["present"] = True
            result["value"] = received_spf.split()[0].lower() if received_spf.split() else None
            result["pass"] = result["value"] == "pass"

        return result

    def check_dkim(self, headers: dict) -> dict:
        result = {"present": False, "pass": False, "value": None}

        auth = headers.get("Authentication-Results", "")
        m = re.search(r"\bdkim=(\w+)", auth, re.IGNORECASE)
        if m:
            result["present"] = True
            result["value"] = m.group(1).lower()
            result["pass"] = result["value"] == "pass"
        elif "DKIM-Signature" in headers:
            # Signature present but result not in Authentication-Results
            result["present"] = True
            result["value"] = "unknown"

        return result

    def check_dmarc(self, headers: dict) -> dict:
        result = {"present": False, "pass": False, "value": None}

        auth = headers.get("Authentication-Results", "")
        m = re.search(r"\bdmarc=(\w+)", auth, re.IGNORECASE)
        if m:
            result["present"] = True
            result["value"] = m.group(1).lower()
            result["pass"] = result["value"] == "pass"

        return result

    def check_reply_to_mismatch(self, headers: dict) -> bool:
        """Return True if Reply-To domain differs from From domain."""
        from_header = headers.get("From", "")
        reply_to = headers.get("Reply-To", "")
        if not reply_to:
            return False

        from_domain = self._extract_domain(from_header)
        reply_domain = self._extract_domain(reply_to)

        if from_domain and reply_domain:
            return from_domain.lower() != reply_domain.lower()
        return False

    def check_display_name_spoofing(self, sender: str) -> bool:
        """
        Detect display name spoofing: e.g. "PayPal Support <attacker@evil.com>"
        Flags when a known brand appears in the display name but not in the email domain.
        """
        display_match = re.match(r'^(.+?)\s*<', sender)
        email_match = re.search(r'<([^>]+)>', sender)

        if not display_match or not email_match:
            return False

        display_name = display_match.group(1).strip(' "\'').lower()
        email_addr = email_match.group(1).lower()
        email_domain = email_addr.split("@")[-1] if "@" in email_addr else ""

        for brand in KNOWN_BRANDS:
            if brand in display_name and brand not in email_domain:
                logging.debug(f"Display name spoofing: '{display_name}' vs domain '{email_domain}'")
                return True
        return False

    def check_from_header_mismatch(self, headers: dict) -> bool:
        """Check if 'From' and 'Return-Path' / 'Envelope-From' domains differ."""
        from_header = headers.get("From", "")
        return_path = headers.get("Return-Path", "")
        if not return_path:
            return False

        from_domain = self._extract_domain(from_header)
        return_domain = self._extract_domain(return_path)

        if from_domain and return_domain:
            return from_domain.lower() != return_domain.lower()
        return False

    def _extract_domain(self, header_value: str) -> Optional[str]:
        m = re.search(r"@([\w.-]+)", header_value)
        return m.group(1) if m else None

    def analyze(self, email_data: dict) -> dict:
        headers = email_data.get("headers", {})
        sender = email_data.get("sender", "")

        return {
            "spf": self.check_spf(headers),
            "dkim": self.check_dkim(headers),
            "dmarc": self.check_dmarc(headers),
            "reply_to_mismatch": self.check_reply_to_mismatch(headers),
            "display_name_spoofing": self.check_display_name_spoofing(sender),
            "from_return_path_mismatch": self.check_from_header_mismatch(headers),
        }
