"""Audit a trusted local NDJSON stream of saved response headers without network access."""
import argparse
from contextlib import nullcontext
import json
import re
import sys

from audit import inspect

LIMIT = 128 * 1024
MAX_RECORDS = 10000


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON field")
        result[key] = value
    return result


def review(data):
    if not isinstance(data, dict) or set(data) != {"id", "response"}:
        raise ValueError("expected id and response")
    label, response = data["id"], data["response"]
    if not isinstance(label, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,80}", label):
        raise ValueError("id must be a non-sensitive label")
    if not isinstance(response, str) or any(ord(c) < 32 and c not in "\t\r\n" or ord(c) == 127 for c in response):
        raise ValueError("invalid response text")
    if re.search(r"\r(?!\n)|[\u0085\u2028\u2029]", response):
        raise ValueError("unsupported header line boundary")
    if not response.endswith(("\n\n", "\r\n\r\n")):
        raise ValueError("response must end at the first blank line; exclude bodies")
    if re.search(r"\r?\n\r?\n.", response, re.DOTALL):
        raise ValueError("multiple header blocks or body data are unsupported")
    findings = inspect(response)
    return {"id": label, "finding_count": len(findings), "findings": findings}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("records", help="local file or - for stdin")
    args = parser.parse_args()
    seen, highest = set(), 0
    try:
        with (nullcontext(sys.stdin.buffer) if args.records == "-" else open(args.records, "rb")) as source:
            for number in range(1, MAX_RECORDS + 2):
                line = source.readline(LIMIT + 1)
                if not line:
                    break
                if len(line) > LIMIT or number > MAX_RECORDS:
                    raise ValueError("input exceeds record size or count limit")
                try:
                    result = review(json.loads(line.decode("utf-8"), object_pairs_hook=unique_object))
                    if result["id"] in seen:
                        raise ValueError("duplicate record id")
                    seen.add(result["id"])
                    status = int(bool(result["findings"]))
                    result.update(record=number, status="review" if status else "pass")
                except (ValueError, RecursionError):
                    status, result = 2, {"record": number, "status": "invalid"}
                highest = max(highest, status)
                print(json.dumps(result, sort_keys=True), flush=True)
    except (OSError, ValueError):
        print("Could not read the authorized stream or input limit exceeded.", file=sys.stderr)
        return 2
    return highest if number > 1 else 2


if __name__ == "__main__":
    sys.exit(main())
