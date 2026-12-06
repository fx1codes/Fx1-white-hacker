#!/usr/bin/env python3
import re
import sys
from pathlib import Path

DATA = (
    Path.home()
    / ".local"
    / "share"
    / "fx1-white-hacker"
    / "contacts"
)

EMAIL_RE = re.compile(
    r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}"
)

PHONE_RE = re.compile(
    r"(?<!\d)(?:\+?1[\s.-]?)?"
    r"(?:\(\s*\d{3}\s*\)|\d{3})"
    r"[\s.-]?\d{3}[\s.-]?\d{4}(?!\d)"
)


def read_existing(path):
    if not path.exists():
        return set()
    return {
        line.strip()
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    }


def append_new(path, entries):
    existing = read_existing(path)
    new_entries = sorted(entries - existing)

    if new_entries:
        with path.open("a", encoding="utf-8") as file:
            for entry in new_entries:
                file.write(entry + "\n")
        path.chmod(0o600)

    return len(new_entries)


def main():
    source = (
        Path(sys.argv[1]).expanduser()
        if len(sys.argv) > 1
        else DATA / "incoming.txt"
    )

    if not source.is_absolute():
        source = Path.cwd() / source

    if not source.is_file():
        print("Input file not found.")
        print(f"Default input location: {DATA / 'incoming.txt'}")
        return 1

    content = source.read_text(
        encoding="utf-8",
        errors="replace"
    )

    emails = {item.lower() for item in EMAIL_RE.findall(content)}

    phones = set()
    for match in PHONE_RE.findall(content):
        digits = re.sub(r"\D", "", match)
        if len(digits) == 10:
            digits = "1" + digits
        if len(digits) == 11 and digits.startswith("1"):
            phones.add("+" + digits)

    DATA.mkdir(parents=True, exist_ok=True)
    DATA.chmod(0o700)

    email_count = append_new(DATA / "emails.txt", emails)
    phone_count = append_new(DATA / "phone_numbers.txt", phones)

    print("Private contact import completed.")
    print(f"Valid email addresses found: {len(emails)}")
    print(f"New email addresses saved: {email_count}")
    print(f"Valid US phone numbers found: {len(phones)}")
    print(f"New phone numbers saved: {phone_count}")
    print(f"Storage: {DATA}")
    print("Contact values were not displayed.")


if __name__ == "__main__":
    raise SystemExit(main())
