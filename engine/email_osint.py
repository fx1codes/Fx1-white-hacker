#!/usr/bin/env python3

import argparse
import json
import re
import shutil
import subprocess
from datetime import datetime, timezone
from pathlib import Path


def dns_lookup(name, record_type):
    if not shutil.which("dig"):
        return [], "dig is not installed"

    try:
        result = subprocess.run(
            ["dig", "+time=3", "+tries=1", "+short",
             name, record_type],
            capture_output=True,
            text=True,
            timeout=8
        )

        records = [
            line.strip()
            for line in result.stdout.splitlines()
            if line.strip()
        ]

        return records, None

    except subprocess.TimeoutExpired:
        return [], "DNS query timed out"
    except Exception as exc:
        return [], str(exc)


def analyse_email(email):
    email = email.strip()

    if len(email) > 254 or not re.fullmatch(
        r"[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@"
        r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}"
        r"[A-Za-z0-9])?(?:\.[A-Za-z0-9]"
        r"(?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+",
        email
    ):
        raise ValueError("Invalid email address format")

    local, domain = email.rsplit("@", 1)
    domain = domain.lower()

    report = {
        "tool": "FX1 SHADOWCORE Email OSINT",
        "version": "1.0",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "target": email,
        "domain": domain,
        "scope": "Passive DNS reconnaissance only",
        "results": {}
    }

    checks = {
        "A": (domain, "A"),
        "AAAA": (domain, "AAAA"),
        "MX": (domain, "MX"),
        "NS": (domain, "NS"),
        "SPF": (domain, "TXT"),
        "DMARC": (f"_dmarc.{domain}", "TXT")
    }

    for label, (hostname, record_type) in checks.items():
        records, error = dns_lookup(hostname, record_type)

        if label in ("SPF", "DMARC"):
            records = [
                item for item in records
                if (
                    "v=spf1" in item.lower()
                    if label == "SPF"
                    else "v=dmarc1" in item.lower()
                )
            ]

        report["results"][label] = {
            "records": records,
            "error": error
        }

    report["assessment"] = {
        "mx_configured": bool(report["results"]["MX"]["records"]),
        "spf_configured": bool(report["results"]["SPF"]["records"]),
        "dmarc_configured": bool(report["results"]["DMARC"]["records"]),
        "dns_available": bool(
            report["results"]["A"]["records"]
            or report["results"]["AAAA"]["records"]
        )
    }

    return report


def main():
    parser = argparse.ArgumentParser(
        description="FX1 SHADOWCORE Passive Email OSINT"
    )

    parser.add_argument("email", help="Email address to assess")
    parser.add_argument(
        "--output",
        default="reports/email_osint",
        help="Report output directory"
    )

    args = parser.parse_args()

    try:
        report = analyse_email(args.email)
    except ValueError as exc:
        parser.error(str(exc))

    output_dir = Path(args.output)
    output_dir.mkdir(parents=True, exist_ok=True)

    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    filename = output_dir / f"email_osint_{timestamp}.json"

    filename.write_text(
        json.dumps(report, indent=4),
        encoding="utf-8"
    )

    print("\n======================================")
    print("       FX1 SHADOWCORE")
    print("       EMAIL OSINT ENGINE")
    print("======================================")

    print(f"\nTarget: {report['target']}")
    print(f"Domain: {report['domain']}")

    for name, result in report["results"].items():
        print(f"\n[{name}]")

        if result["error"]:
            print("Error:", result["error"])
        elif result["records"]:
            for record in result["records"]:
                print(" ", record)
        else:
            print("  No matching records found")

    print("\n[ASSESSMENT]")

    for name, value in report["assessment"].items():
        print(f"{name}: {'YES' if value else 'NO'}")

    print(f"\nJSON report: {filename}")
    print("\nCompleted. No email was sent or mailbox accessed.")


if __name__ == "__main__":
    main()
