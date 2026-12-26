"""Regression tests for the evidence reader, using synthetic tool output only."""

import io
from contextlib import redirect_stdout
from copy import deepcopy
from hashlib import sha256
from pathlib import Path
import struct
from tempfile import TemporaryDirectory
import unittest
import zlib

from evidence import METHODS, ReviewRequired, check_evidence, check_overlay, check_tests, check_vcard


def synthetic_report():
    cases = [
        {"nodeType": "Test Case", "name": method + "()", "result": "Passed",
         "nodeIdentifier": "QualificationTests/" + method + "()"}
        for method in METHODS
    ]
    return {
        "devices": [{"deviceId": "synthetic", "osVersion": "27.0"}],
        "testNodes": [{"nodeType": "Unit test bundle", "name": "QualificationTests",
                       "children": [{"nodeType": "Test Suite", "children": cases}]}],
    }


def synthetic_pair():
    records = []
    for index, title in enumerate(("Project Lead", "Studio Lead"), 1):
        records.extend(["BEGIN:VCARD", "VERSION:3.0", "N:Vale;Mira;;;", "FN:Mira Vale",
                        "ORG:Cypress Example Works;", "TITLE:" + title,
                        f"EMAIL;type=INTERNET;type=WORK;type=pref:alias{index}@example.org", "END:VCARD"])
    return ("\r\n".join(records) + "\r\n").encode("ascii")


def synthetic_png():
    def chunk(kind, payload):
        return (struct.pack(">I", len(payload)) + kind + payload +
                struct.pack(">I", zlib.crc32(kind + payload)))

    header = struct.pack(">IIBBBBB", 1050, 600, 8, 0, 0, 0, 0)
    blank = zlib.compress(bytes(1051 * 600))
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", header)
            + chunk(b"IDAT", blank) + chunk(b"IEND", b""))


class TestInventory(unittest.TestCase):
    def setUp(self):
        self.report = synthetic_report()
        self.cases = self.report["testNodes"][0]["children"][0]["children"]
        self.summary = {"result": "Passed", "totalTestCount": 4, "passedTests": 4,
                        "failedTests": 0, "skippedTests": 0, "expectedFailures": 0}

    def check(self):
        with redirect_stdout(io.StringIO()):
            check_tests(self.report, self.summary, "synthetic", "27.0")

    def test_exact_inventory(self):
        self.check()

    def test_missing(self):
        self.cases.pop()
        self.assertRaises(ReviewRequired, self.check)

    def test_duplicate(self):
        self.cases[2] = deepcopy(self.cases[0])
        self.assertRaises(ReviewRequired, self.check)

    def test_unexpected(self):
        self.cases.append(dict(self.cases[0], name="testExtra()"))
        self.assertRaises(ReviewRequired, self.check)

    def test_wrong_suite(self):
        self.cases[0]["nodeIdentifier"] = "Other/" + self.cases[0]["name"]
        self.assertRaises(ReviewRequired, self.check)

    def test_wrong_bundle(self):
        self.report["testNodes"][0]["name"] = "Other"
        self.assertRaises(ReviewRequired, self.check)

    def test_wrong_destination(self):
        self.report["devices"][0]["deviceId"] = "different"
        self.assertRaises(ReviewRequired, self.check)

    def test_nonpass(self):
        for status in ("Skipped", "Failed", "Expected Failure", "Unknown"):
            with self.subTest(status=status):
                self.cases[0]["result"] = status
                self.assertRaises(ReviewRequired, self.check)

    def test_retry(self):
        self.cases[0]["children"] = [{"nodeType": "Test Case Run"}]
        self.assertRaises(ReviewRequired, self.check)

    def test_inconsistent_summary(self):
        self.summary["skippedTests"] = 1
        self.assertRaises(ReviewRequired, self.check)


class TestReceipts(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.directory = Path(temp.name)
        self.fixtures = {"D01": (42, "a" * 64), "D08-back": (39, "b" * 64)}
        pair = synthetic_pair()
        png = synthetic_png()
        (self.directory / "pair").write_bytes(pair)
        lines = [
            "Do not publish this arbitrary raw diagnostic",
            "B14 D01 bytes=42 w=300 h=172 hash=" + "a" * 64,
            "B37 authBefore=0 authAfter=0",
            f"B37 bytes={len(pair)} SHA256={sha256(pair).hexdigest()}",
            "B37 version3=2 version4=0",
        ]
        for index in range(1, 9):
            lines.append(f"B14 exif={index} w=300 h=172 mae=0.1")
        for mode in ("true", "false"):
            for owner, key in (("P1", "D01"), ("P3", "D08-back")):
                size, digest = self.fixtures[key]
                lines.append(f"B28 inline={mode} alias={owner} fixture={key} bytes={size} hash={digest}")
            for writing in ("true", "false"):
                lines.append(f"B41 inline={mode} writing={writing} kind=db observed=false complete=false")
            for index in range(1, 4):
                label = f"B17-D01-v3-correction-{mode}-r{index}"
                lines.append(f"{label} observations=8 requestSeconds=0.1")
                for field, box in (("work", "48,286,479,30"), ("mobile", "48,346,509,30"),
                                   ("email", "48,406,382,38")):
                    lines.append(f"{label} field={field} box={box}")
                    lines.append(f"{label} field={field} exactCount=1 validBoxes=1 iou=1.0 match=true")
                (self.directory / label).write_bytes(png)
                lines.append(f"{label} overlaySHA256={sha256(png).hexdigest()}")
            lines.append(f"B17 correction={mode} completeTrials=3/3")
        self.console = "\n".join(lines)

    def check(self):
        with redirect_stdout(io.StringIO()) as output:
            check_evidence(self.console, self.directory, self.fixtures)
        return output.getvalue()

    def test_complete_synthetic_receipts_and_redaction(self):
        output = self.check()
        self.assertNotIn("arbitrary", output)
        self.assertNotIn("example.org", output)
        self.assertIn("producerFields=0", output)

    def test_bad_receipts(self):
        for original, altered in [("exif=8", "exif=1"), ("mae=0.1", "mae=10.0"),
                                  ("alias=P3", "alias=P1"), ("authAfter=0", "authAfter=3"),
                                  ("iou=1.0", "iou=0.49"), ("r3", "r2"), ("box=48", "box=140"),
                                  ("box=48", "box=1100"), ("completeTrials=3", "completeTrials=2")]:
            with self.subTest(original=original):
                pristine = self.console
                self.console = pristine.replace(original, altered)
                self.assertRaises(ReviewRequired, self.check)
                self.console = pristine

    def test_missing_overlay(self):
        (self.directory / "B17-D01-v3-correction-true-r1").unlink()
        self.assertRaises(ReviewRequired, self.check)

    def test_truncated_overlay(self):
        self.assertRaises(ReviewRequired, check_overlay, synthetic_png()[:24])

    def test_changed_attachment(self):
        (self.directory / "pair").write_bytes(b"changed")
        self.assertRaises(ReviewRequired, self.check)

    def test_injected_property(self):
        payload = synthetic_pair().replace(b"END:VCARD", b"NOTE:unexpected\r\nEND:VCARD")
        self.assertRaises(ReviewRequired, check_vcard, payload)

    def test_permuted_aliases(self):
        payload = synthetic_pair().replace(b"alias1", b"temp").replace(b"alias2", b"alias1")
        self.assertRaises(ReviewRequired, check_vcard, payload.replace(b"temp", b"alias2"))


if __name__ == "__main__":
    unittest.main()
