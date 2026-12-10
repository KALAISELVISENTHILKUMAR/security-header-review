# Security Header Review

[Open the browser tool](https://kalaiselvisenthilkumar.github.io/security-header-review/). Paste or choose a trusted saved HTTP header block to review HSTS, nosniff, and enforcing CSP. The site never contacts the target or uploads input.

This AI-assisted project reviews saved HTTP response headers for three baseline browser protections. It includes a hosted client-side workbench, a local Python CLI, and synthetic sample data.

## Requirements and setup

Python 3.10 or later. No packages, credentials, or setup scripts are needed. Download or clone this repository, then open a terminal in its root. On Windows, use `py -3` if `python3` is unavailable.

## Run the demo

```bash
python3 audit.py demo.txt
```

The synthetic demo produces **2 findings** and exits with status `1`. Replace `demo.txt` with your own local file using the same format.

Checks HSTS for a positive `max-age`, `X-Content-Type-Options` for `nosniff`, and an enforcing CSP header for a nonblank value. Header names are case-insensitive. Repeated checked headers are rejected for manual review.

| Exit code | Meaning |
| --- | --- |
| 0 | Valid input with no findings |
| 1 | Valid input with findings; see JSON on stdout |
| 2 | Missing or invalid input; see stderr |

## Tests

```bash
python3 -m unittest discover -v
node --test test_browser.mjs
```

## Limits

The input should represent an HTTPS HTML response; the tool cannot verify HTTPS itself. It accepts one saved text block, does not evaluate CSP strength or inheritance, and does not contact or scan any site.

## Practice task

Change one value in the sample, predict the result, and explain the checker’s decision. Add a new test before extending a rule.

## Review a local stream of saved responses

An authorized local reverse proxy, test client, or exporter can provide NDJSON on stdin. This program does not make HTTP requests:

```sh
python3 records.py - < records.ndjson
python3 -m unittest discover -v
```

Each input line has a non-sensitive ID and one textual HTTP status/header block ending in a blank line, with no response body. Export only the checked header lines where possible and never include cookies, authorization, or private identifiers. The report prints check names, not raw headers, values, or parse excerpts. It emits one flushed JSON result per record, exits 1 if any needs review, and exits 2 if any is invalid or the stream is empty or exceeds 128 KiB per record / 10,000 records. A malformed record can be followed by valid records; consumers must still check the final code. This checks baseline header syntax/presence, not effective browser security or a site's live posture. AI-assisted; verified against saved fixtures locally.
