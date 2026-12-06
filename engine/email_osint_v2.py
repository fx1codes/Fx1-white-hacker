#!/usr/bin/env python3
"""
FX1 SHADOWCORE - Email OSINT Engine v2
Free-source passive email and domain intelligence.

No mailbox verification, credential retrieval, login attempts,
or collection of stolen credential data.
"""

import argparse
import csv
import json
import re
import shutil
import subprocess
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import quote
from hibp_breach_lookup import lookup_breaches


VERSION = "2.1.0"
USER_AGENT = "FX1-SHADOWCORE-EmailOSINT/2.1"
EMAIL_RE = re.compile(
    r"^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@"
    r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
    r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$"
)

DOMAIN_CACHE = {}


def dns_lookup(host, record_type):
    if not shutil.which("dig"):
        return [], "dig is not installed"

    try:
        result = subprocess.run(
            [
                "dig", "+time=3", "+tries=1",
                "+short", host, record_type
            ],
            capture_output=True,
            text=True,
            timeout=8,
            check=False
        )

        records = sorted(set(
            line.strip()
            for line in result.stdout.splitlines()
            if line.strip()
        ))

        return records, None

    except subprocess.TimeoutExpired:
        return [], "DNS query timed out"
    except OSError as exc:
        return [], str(exc)


def rdap_lookup(domain):
    """Retrieve public domain registration metadata, not registrant PII."""
    url = "https://rdap.org/domain/" + quote(domain, safe="")

    request = urllib.request.Request(
        url,
        headers={
            "User-Agent": USER_AGENT,
            "Accept": "application/rdap+json, application/json"
        }
    )

    try:
        with urllib.request.urlopen(request, timeout=12) as response:
            data = json.loads(response.read().decode("utf-8"))

        events = {}
        for event in data.get("events", []):
            action = event.get("eventAction", "")
            if action in ("registration", "expiration", "last changed"):
                events[action] = event.get("eventDate")

        nameservers = [
            item.get("ldhName")
            for item in data.get("nameservers", [])
            if item.get("ldhName")
        ]

        registrar = None
        for entity in data.get("entities", []):
            if "registrar" in entity.get("roles", []):
                registrar = entity.get("handle")
                break

        return {
            "available": True,
            "domain": data.get("ldhName", domain),
            "handle": data.get("handle"),
            "registrar_id": registrar,
            "registration_date": events.get("registration"),
            "expiration_date": events.get("expiration"),
            "last_changed": events.get("last changed"),
            "status": data.get("status", []),
            "nameservers": nameservers,
            "source": "ICANN-compatible RDAP service"
        }, None

    except urllib.error.HTTPError as exc:
        return None, f"RDAP HTTP {exc.code}"
    except urllib.error.URLError as exc:
        return None, f"RDAP connection error: {exc.reason}"
    except (TimeoutError, OSError):
        return None, "RDAP request timed out or failed"
    except (ValueError, json.JSONDecodeError):
        return None, "Invalid RDAP response"
    except Exception as exc:
        return None, f"RDAP error: {exc}"


def inspect_domain(domain):
    if domain in DOMAIN_CACHE:
        return DOMAIN_CACHE[domain]

    checks = {
        "A": (domain, "A"),
        "AAAA": (domain, "AAAA"),
        "MX": (domain, "MX"),
        "NS": (domain, "NS"),
        "TXT": (domain, "TXT"),
        "DMARC": (f"_dmarc.{domain}", "TXT")
    }

    results = {}

    for label, (hostname, record_type) in checks.items():
        records, error = dns_lookup(hostname, record_type)

        if label == "TXT":
            spf = [
                item for item in records
                if "v=spf1" in item.lower()
            ]
            results["SPF"] = {"records": spf, "error": error}
        elif label == "DMARC":
            dmarc = [
                item for item in records
                if "v=dmarc1" in item.lower()
            ]
            results[label] = {"records": dmarc, "error": error}
        else:
            results[label] = {"records": records, "error": error}

    rdap, rdap_error = rdap_lookup(domain)

    mx_ok = bool(results["MX"]["records"])
    spf_ok = bool(results["SPF"]["records"])
    dmarc_ok = bool(results["DMARC"]["records"])
    dns_ok = bool(
        results["A"]["records"] or results["AAAA"]["records"]
    )

    # This measures observable domain email-security configuration,
    # not the reputation or compromise status of an individual.
    score = 100
    if not mx_ok:
        score -= 25
    if not spf_ok:
        score -= 20
    if not dmarc_ok:
        score -= 20
    if not dns_ok:
        score -= 15

    assessment = {
        "mx_configured": mx_ok,
        "spf_configured": spf_ok,
        "dmarc_configured": dmarc_ok,
        "dns_address_record_found": dns_ok,
        "domain_configuration_score": max(0, score),
        "score_scope": "Domain configuration only; not email reputation"
    }

    result = {
        "domain": domain,
        "dns": results,
        "rdap": rdap,
        "rdap_error": rdap_error,
        "assessment": assessment
    }

    DOMAIN_CACHE[domain] = result
    return result


def validate_email(value):
    value = value.strip()

    if len(value) > 254 or not EMAIL_RE.fullmatch(value):
        return None

    local, domain = value.rsplit("@", 1)

    if len(local) > 64:
        return None

    return {
        "email": value,
        "domain": domain.lower()
    }


def load_targets(email, filename, column):
    raw = []

    if email:
        raw.append(email)

    if filename:
        path = Path(filename)

        if not path.is_file():
            raise FileNotFoundError(f"Input file not found: {path}")

        if path.suffix.lower() == ".csv":
            with path.open(
                "r", encoding="utf-8-sig", newline=""
            ) as handle:
                reader = csv.DictReader(handle)

                if not reader.fieldnames:
                    raise ValueError("CSV has no header row")

                selected = column
                if not selected:
                    candidates = {
                        name.lower(): name for name in reader.fieldnames
                    }
                    for candidate in ("email", "email_address",
                                      "address", "target"):
                        if candidate in candidates:
                            selected = candidates[candidate]
                            break

                if not selected:
                    raise ValueError(
                        "Cannot identify email column. "
                        "Use --email-column COLUMN"
                    )

                if selected not in reader.fieldnames:
                    raise ValueError(
                        f"CSV column not found: {selected}"
                    )

                raw.extend(
                    row.get(selected, "").strip()
                    for row in reader
                    if row.get(selected)
                )
        else:
            raw.extend(
                line.strip()
                for line in path.read_text(
                    encoding="utf-8-sig"
                ).splitlines()
                if line.strip() and not line.lstrip().startswith("#")
            )

    valid = []
    invalid = []
    seen = set()

    for item in raw:
        parsed = validate_email(item)
        if not parsed:
            invalid.append(item)
            continue

        key = parsed["email"].casefold()
        if key not in seen:
            seen.add(key)
            valid.append(parsed)

    return valid, invalid


def investigate(target):
    email = target["email"]
    domain = target["domain"]

    domain_report = inspect_domain(domain)
    breach_report = lookup_breaches(email)

    return {
        "target": email,
        "domain": domain,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "scope": "Authorized passive OSINT",
        "individual_mailbox_verified": False,
        "breach_lookup": breach_report,
        "domain_intelligence": domain_report
    }


def main():
    parser = argparse.ArgumentParser(
        description="FX1 SHADOWCORE Email OSINT Engine v2"
    )

    parser.add_argument(
        "email", nargs="?",
        help="One email address to investigate"
    )
    parser.add_argument(
        "--file",
        help="Bulk TXT or CSV email input"
    )
    parser.add_argument(
        "--email-column",
        help="Email column name for CSV input"
    )
    parser.add_argument(
        "--authorized",
        action="store_true",
        help="Confirm you own or are authorized to assess these addresses"
    )
    parser.add_argument(
        "--output",
        default="reports/email_osint_v2",
        help="Output directory"
    )

    args = parser.parse_args()

    if not args.authorized:
        parser.error(
            "Authorization required. Add --authorized only "
            "for addresses you own or are permitted to assess."
        )

    if not args.email and not args.file:
        parser.error("Provide an email address or --file")

    if args.email and args.file:
        parser.error("Use one input mode: email OR --file")

    try:
        targets, invalid = load_targets(
            args.email, args.file, args.email_column
        )
    except (OSError, ValueError) as exc:
        parser.error(str(exc))

    if not targets:
        parser.error("No valid email addresses found")

    output_dir = Path(args.output)
    output_dir.mkdir(parents=True, exist_ok=True)

    reports = []

    print("\n========================================")
    print("       FX1 SHADOWCORE EMAIL OSINT")
    print("              ENGINE v2.1")
    print("========================================")
    print(f"Valid unique targets: {len(targets)}")
    print(f"Invalid entries: {len(invalid)}")
    print("Mode: Passive DNS, public RDAP and HIBP breach lookup")
    print("Authorization: Confirmed by operator")

    for index, target in enumerate(targets, start=1):
        print(
            f"\n[{index}/{len(targets)}] "
            f"Investigating {target['email']}"
        )

        report = investigate(target)
        reports.append(report)

        assessment = report["domain_intelligence"]["assessment"]
        print("  MX:", "YES" if assessment["mx_configured"] else "NO")
        print("  SPF:", "YES" if assessment["spf_configured"] else "NO")
        print("  DMARC:", "YES" if assessment["dmarc_configured"] else "NO")
        print(
            "  Domain configuration score:",
            assessment["domain_configuration_score"], "/100"
        )

        breach = report.get("breach_lookup", {})
        breach_status = breach.get("status", "unknown")

        if breach_status == "found":
            breach_items = breach.get("breaches", [])
            print("  Data breaches:", breach.get("breach_count", len(breach_items)))

            for item in breach_items:
                name = item.get("name") or item.get("title") or "Unnamed breach"
                date = item.get("breach_date") or "Date unavailable"
                exposed = ", ".join(item.get("data_classes", []))
                print(f"    - {name} ({date})")
                if exposed:
                    print(f"      Exposed data categories: {exposed}")

        elif breach_status == "no_breaches_found":
            print("  Data breaches: No matching breaches found")

        else:
            reason = breach.get("reason") or breach.get("message") or breach_status
            print(f"  Data breaches: Lookup unavailable ({reason})")

        # Be polite to public RDAP and DNS infrastructure.
        if index < len(targets):
            time.sleep(0.25)

    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")

    json_path = output_dir / f"email_osint_v2_{stamp}.json"
    csv_path = output_dir / f"email_osint_v2_{stamp}.csv"

    combined = {
        "tool": "FX1 SHADOWCORE Email OSINT",
        "version": VERSION,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "input_count": len(targets) + len(invalid),
        "valid_unique_count": len(targets),
        "invalid_count": len(invalid),
        "invalid_entries": invalid,
        "source_policy": (
            "Public DNS, RDAP and authorized Have I Been Pwned breach "
            "metadata. No mailbox access or credential collection."
        ),
        "results": reports
    }

    json_path.write_text(
        json.dumps(combined, indent=2),
        encoding="utf-8"
    )

    with csv_path.open(
        "w", encoding="utf-8", newline=""
    ) as handle:
        writer = csv.DictWriter(
            handle,
            fieldnames=[
                "email", "domain", "mx_configured",
                "spf_configured", "dmarc_configured",
                "dns_address_record_found",
                "domain_configuration_score",
                "rdap_available", "breach_status",
                "breach_count", "breach_names"
            ]
        )
        writer.writeheader()

        for report in reports:
            assessment = report["domain_intelligence"]["assessment"]
            writer.writerow({
                "email": report["target"],
                "domain": report["domain"],
                "mx_configured": assessment["mx_configured"],
                "spf_configured": assessment["spf_configured"],
                "dmarc_configured": assessment["dmarc_configured"],
                "dns_address_record_found": assessment[
                    "dns_address_record_found"
                ],
                "domain_configuration_score": assessment[
                    "domain_configuration_score"
                ],
                "rdap_available": bool(
                    report["domain_intelligence"]["rdap"]
                ),
                "breach_status": report.get(
                    "breach_lookup", {}
                ).get("status", "unknown"),
                "breach_count": report.get(
                    "breach_lookup", {}
                ).get("breach_count", 0),
                "breach_names": "; ".join(
                    item.get("name") or item.get("title") or "Unnamed"
                    for item in report.get(
                        "breach_lookup", {}
                    ).get("breaches", [])
                )
            })

    print("\n========================================")
    print("INVESTIGATION COMPLETED")
    print("========================================")
    print(f"JSON report: {json_path}")
    print(f"CSV report:  {csv_path}")
    print("No mailbox was accessed.")
    print("No passwords or stolen credentials were collected.")


if __name__ == "__main__":
    main()
