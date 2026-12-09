import json
from pathlib import Path
import subprocess
import sys
import unittest


def run(raw):
    return subprocess.run([sys.executable,"records.py","-"], cwd=Path(__file__).parent,
                          input=raw, capture_output=True, text=True, timeout=5)


class StreamTests(unittest.TestCase):
    def test_per_record_and_no_header_values(self):
        raw = Path(__file__).with_name("records.ndjson").read_text()
        raw += json.dumps({"id":"privacy","response":"HTTP/1.1 200 OK\r\nSet-Cookie: SOME-PRIVATE-VALUE\r\n\r\n"}) + "\n"
        result = run(raw)
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertNotIn("SOME-PRIVATE-VALUE",result.stdout)
        self.assertEqual([json.loads(line)["status"] for line in result.stdout.splitlines()],["pass","review","review"])

    def test_duplicate_and_body_are_invalid_but_later_good_record_emits(self):
        raw = Path(__file__).with_name("records.ndjson").read_text().splitlines()[0]
        body = json.dumps({"id":"body","response":"HTTP/1.1 200 OK\n\nFAKE-BODY\n\n"})
        later = raw.replace("frontend-ok","another")
        result = run("\n".join((raw, raw, body, later)) + "\n")
        self.assertEqual(result.returncode,2,result.stderr)
        self.assertNotIn("FAKE-BODY",result.stdout)
        self.assertEqual([json.loads(line)["status"] for line in result.stdout.splitlines()],
                         ["pass","invalid","invalid","pass"])

    def test_empty_and_oversized(self):
        self.assertEqual(run("").returncode,2)
        self.assertEqual(run(" "*(128*1024+1)).returncode,2)
