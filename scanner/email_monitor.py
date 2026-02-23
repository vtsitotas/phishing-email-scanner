"""
IMAP-based email monitor.
Connects to a mailbox and yields parsed email data for each unread message.
"""

import imaplib
import email
import time
import logging
from email.header import decode_header
from typing import Generator, Optional


class EmailMonitor:
    def __init__(self, config: dict):
        cfg = config["email"]
        self.host = cfg["imap_host"]
        self.port = cfg.get("imap_port", 993)
        self.username = cfg["username"]
        self.password = cfg["password"]
        self.poll_interval = cfg.get("poll_interval", 60)
        self.conn: Optional[imaplib.IMAP4_SSL] = None

    def connect(self):
        self.conn = imaplib.IMAP4_SSL(self.host, self.port)
        self.conn.login(self.username, self.password)
        self.conn.select("INBOX")
        logging.info(f"Connected to {self.host} as {self.username}")

    def disconnect(self):
        if self.conn:
            try:
                self.conn.logout()
            except Exception:
                pass

    def fetch_unread(self) -> Generator[dict, None, None]:
        _, msg_ids = self.conn.search(None, "UNSEEN")
        ids = msg_ids[0].split()
        logging.info(f"Found {len(ids)} unread email(s)")
        for msg_id in ids:
            _, msg_data = self.conn.fetch(msg_id, "(RFC822)")
            raw = msg_data[0][1]
            msg = email.message_from_bytes(raw)
            yield self._parse_email(msg, msg_id)

    def _parse_email(self, msg: email.message.Message, msg_id: bytes) -> dict:
        subject = self._decode_str(msg.get("Subject", ""))
        sender = msg.get("From", "")
        headers = dict(msg.items())
        body_plain = ""
        body_html = ""
        attachments = []

        if msg.is_multipart():
            for part in msg.walk():
                content_type = part.get_content_type()
                disposition = str(part.get("Content-Disposition", ""))

                if "attachment" in disposition:
                    data = part.get_payload(decode=True)
                    if data:
                        attachments.append(
                            {
                                "filename": part.get_filename() or "unknown",
                                "data": data,
                                "content_type": content_type,
                            }
                        )
                elif content_type == "text/plain" and "attachment" not in disposition:
                    payload = part.get_payload(decode=True)
                    if payload:
                        body_plain = payload.decode("utf-8", errors="replace")
                elif content_type == "text/html" and "attachment" not in disposition:
                    payload = part.get_payload(decode=True)
                    if payload:
                        body_html = payload.decode("utf-8", errors="replace")
        else:
            payload = msg.get_payload(decode=True)
            if payload:
                body_plain = payload.decode("utf-8", errors="replace")

        return {
            "msg_id": msg_id,
            "subject": subject,
            "sender": sender,
            "headers": headers,
            "body_plain": body_plain,
            "body_html": body_html,
            "attachments": attachments,
        }

    def _decode_str(self, value: str) -> str:
        parts = decode_header(value)
        result = []
        for part, encoding in parts:
            if isinstance(part, bytes):
                result.append(part.decode(encoding or "utf-8", errors="replace"))
            else:
                result.append(str(part))
        return "".join(result)

    def monitor(self, callback):
        """Continuously poll for new emails and pass each to callback."""
        self.connect()
        logging.info("Monitoring started. Press Ctrl+C to stop.")
        try:
            while True:
                try:
                    self.conn.noop()
                except Exception:
                    logging.warning("Connection lost, reconnecting...")
                    self.connect()

                for email_data in self.fetch_unread():
                    callback(email_data)

                time.sleep(self.poll_interval)
        except KeyboardInterrupt:
            logging.info("Monitoring stopped by user.")
        finally:
            self.disconnect()
