#!/usr/bin/env python3
"""
Phishing Email Scanner - Main entry point.

Usage:
    python main.py                        # Monitor continuously
    python main.py --once                 # Scan unread emails once and exit
    python main.py --config my.yaml       # Use custom config file
    python main.py --min-score 30         # Override alert threshold
"""

import argparse
import logging
import sys

import yaml

from scanner.email_monitor import EmailMonitor
from scanner.url_analyzer import URLAnalyzer
from scanner.header_checker import HeaderChecker
from scanner.attachment_scanner import AttachmentScanner
from scanner.scoring_engine import ScoringEngine
from scanner.reporter import Reporter


def setup_logging():
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(message)s",
        handlers=[
            logging.StreamHandler(sys.stdout),
            logging.FileHandler("scanner.log"),
        ],
    )


def load_config(path: str) -> dict:
    try:
        with open(path) as f:
            return yaml.safe_load(f)
    except FileNotFoundError:
        logging.error(f"Config file not found: {path}")
        sys.exit(1)
    except yaml.YAMLError as e:
        logging.error(f"Config parse error: {e}")
        sys.exit(1)


def process_email(email_data, url_analyzer, header_checker, attachment_scanner, scoring_engine, reporter, min_score):
    logging.info(
        f"Scanning: From={email_data['sender']!r}  Subject={email_data['subject']!r}"
    )

    text = email_data.get("body_plain", "") + " " + email_data.get("body_html", "")

    urls = url_analyzer.extract_urls(text)
    logging.info(f"  URLs found: {len(urls)}")
    url_results = url_analyzer.analyze_all(urls)

    header_result = header_checker.analyze(email_data)

    att_results = attachment_scanner.analyze_all(email_data.get("attachments", []))
    logging.info(f"  Attachments: {len(att_results)}")

    analysis = {
        "url_results": url_results,
        "header_result": header_result,
        "attachment_results": att_results,
    }

    score_result = scoring_engine.score(analysis)
    logging.info(
        f"  Risk: {score_result['risk_level']} (score={score_result['score']}/100)"
    )
    if score_result["triggered_rules"]:
        for rule in score_result["triggered_rules"]:
            logging.info(f"    ! {rule}")

    reporter.report(email_data, analysis, score_result, min_score=min_score)


def main():
    setup_logging()

    parser = argparse.ArgumentParser(
        description="Phishing Email Scanner",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    parser.add_argument("--config", default="config.yaml", help="Path to YAML config (default: config.yaml)")
    parser.add_argument("--once", action="store_true", help="Scan once and exit instead of monitoring")
    parser.add_argument("--min-score", type=int, default=None, help="Minimum risk score to generate a report/alert (0-100)")
    args = parser.parse_args()

    config = load_config(args.config)
    min_score = args.min_score if args.min_score is not None else config.get("alerts", {}).get("min_score", 20)

    url_analyzer = URLAnalyzer(config)
    header_checker = HeaderChecker()
    attachment_scanner = AttachmentScanner(config)
    scoring_engine = ScoringEngine()
    reporter = Reporter(config)
    monitor = EmailMonitor(config)

    def callback(email_data):
        process_email(
            email_data, url_analyzer, header_checker,
            attachment_scanner, scoring_engine, reporter, min_score,
        )

    if args.once:
        monitor.connect()
        for email_data in monitor.fetch_unread():
            callback(email_data)
        monitor.disconnect()
    else:
        monitor.monitor(callback)


if __name__ == "__main__":
    main()
