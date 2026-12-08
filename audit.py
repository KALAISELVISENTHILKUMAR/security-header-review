"""Review synthetic saved HTTP response headers for three baseline browser protections without fetching a URL."""
import argparse
import json
from pathlib import Path
import sys

import re


CHECKED = {"strict-transport-security", "x-content-type-options", "content-security-policy"}
TOKEN = re.compile(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+")


def inspect(data):
    lines = data.splitlines()
    if not lines or not re.fullmatch(r"HTTP/\d(?:\.\d)? [1-5][0-9]{2}(?: .*)?", lines[0]):
        raise ValueError("Expected an HTTP status line followed by saved headers")
    headers = {}
    for line in lines[1:]:
        if not line:
            break
        name, colon, value = line.partition(":")
        if not colon or not TOKEN.fullmatch(name):
            raise ValueError("Malformed header line")
        name = name.lower()
        if name in CHECKED:
            if name in headers:
                raise ValueError(f"Duplicate checked header: {name}")
            headers[name] = value.strip()
    findings = []
    hsts = headers.get("strict-transport-security", "")
    ages = [item.strip() for item in hsts.split(";") if item.strip().lower().startswith("max-age")]
    if len(ages) != 1 or not re.fullmatch(r"max-age\s*=\s*0*[1-9][0-9]*", ages[0], re.I):
        findings.append({"rule": "review_hsts"})
    if headers.get("x-content-type-options", "").lower() != "nosniff":
        findings.append({"rule": "review_nosniff"})
    if not headers.get("content-security-policy"):
        findings.append({"rule": "review_csp"})
    return findings


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input", type=Path, help="Local file to review")
    args = parser.parse_args()
    try:
        data = args.input.read_text(encoding="utf-8-sig")
        findings = inspect(data)
    except (OSError, ValueError) as error:
        print(f"Invalid input: {error}", file=sys.stderr)
        return 2
    print(json.dumps({"finding_count": len(findings), "findings": findings}, indent=2))
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main())
