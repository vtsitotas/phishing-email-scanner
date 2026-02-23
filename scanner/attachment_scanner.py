"""
Email attachment scanner.
Computes hashes and looks them up on VirusTotal.
"""

import hashlib
import time
import logging
import requests
from typing import List, Optional

DANGEROUS_EXTENSIONS = {
    ".exe", ".dll", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".jar",
    ".scr", ".pif", ".com", ".msi", ".reg", ".hta", ".wsf", ".lnk",
    ".msp", ".mst", ".cpl", ".drv", ".sys", ".ocx",
}

SUSPICIOUS_EXTENSIONS = {
    ".zip", ".rar", ".7z", ".tar", ".gz", ".bz2", ".iso", ".img",
    ".doc", ".docm", ".xls", ".xlsm", ".ppt", ".pptm",
    ".odt", ".ods", ".odp", ".rtf",
}


class AttachmentScanner:
    def __init__(self, config: dict):
        self.api_key = config["virustotal"]["api_key"]
        self.timeout = config["virustotal"].get("timeout", 30)
        self.base_url = "https://www.virustotal.com/api/v3"
        self.session = requests.Session()
        self.session.headers.update({"x-apikey": self.api_key})

    def compute_hashes(self, data: bytes) -> dict:
        return {
            "md5": hashlib.md5(data).hexdigest(),
            "sha1": hashlib.sha1(data).hexdigest(),
            "sha256": hashlib.sha256(data).hexdigest(),
        }

    def check_extension(self, filename: str) -> dict:
        if not filename or "." not in filename:
            return {"dangerous": False, "suspicious": False, "extension": None}

        ext = "." + filename.rsplit(".", 1)[-1].lower()
        return {
            "dangerous": ext in DANGEROUS_EXTENSIONS,
            "suspicious": ext in SUSPICIOUS_EXTENSIONS,
            "extension": ext,
        }

    def _vt_lookup(self, sha256: str) -> dict:
        """Check if a file hash is known to VirusTotal."""
        try:
            resp = self.session.get(
                f"{self.base_url}/files/{sha256}",
                timeout=self.timeout,
            )
            if resp.status_code == 200:
                attrs = resp.json().get("data", {}).get("attributes", {})
                stats = attrs.get("last_analysis_stats", {})
                return {
                    "found": True,
                    "malicious": stats.get("malicious", 0),
                    "suspicious": stats.get("suspicious", 0),
                    "stats": stats,
                    "name": attrs.get("meaningful_name", ""),
                }
            if resp.status_code == 404:
                return {"found": False, "malicious": 0, "suspicious": 0, "stats": {}, "name": ""}
        except Exception as e:
            logging.error(f"VT hash lookup failed for {sha256}: {e}")
        return {"found": False, "malicious": 0, "suspicious": 0, "stats": {}, "name": ""}

    def analyze_attachment(self, attachment: dict) -> dict:
        filename = attachment.get("filename", "unknown")
        data = attachment.get("data")

        if not data:
            return {"filename": filename, "error": "empty_payload", "malicious": False}

        hashes = self.compute_hashes(data)
        ext_check = self.check_extension(filename)
        vt = self._vt_lookup(hashes["sha256"])

        is_malicious = vt["malicious"] > 0 or ext_check["dangerous"]

        return {
            "filename": filename,
            "size_bytes": len(data),
            "hashes": hashes,
            "extension_check": ext_check,
            "vt_result": vt,
            "malicious": is_malicious,
        }

    def analyze_all(self, attachments: List[dict]) -> List[dict]:
        results = []
        for att in attachments:
            results.append(self.analyze_attachment(att))
            time.sleep(16)  # VT rate limiting
        return results
