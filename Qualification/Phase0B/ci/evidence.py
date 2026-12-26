"""Read only the expected XCTest identities and synthetic measurements from local results."""

from collections import Counter
from hashlib import sha256
import math
import re
import struct
import zlib

METHODS = (
    "testSelectedFixtureAndDerivative",
    "testDetachedVCardCountAndLabelsSmoke",
    "testCoreDataInlineOrExternalRoundTrip",
    "testVisionCleanD01Smoke",
)


class ReviewRequired(Exception):
    """Messages are fixed by the harness, never taken from an Xcode diagnostic."""


def require(condition, message):
    if not condition:
        raise ReviewRequired(message)


def test_cases(nodes, target=None):
    for node in nodes:
        kind = node["nodeType"]
        bundle = target
        if kind.lower().endswith("test bundle"):
            bundle = node["name"].removesuffix(".xctest")
        if kind == "Test Case":
            yield bundle, node
        yield from test_cases(node.get("children", []), bundle)


def check_tests(report, summary, udid, version):
    devices = report["devices"]
    require(len(devices) == 1 and devices[0]["deviceId"].lower() == udid.lower()
            and devices[0]["osVersion"] == version, "Unexpected test destination")
    cases = list(test_cases(report["testNodes"]))
    identities = []
    for target, case in cases:
        method = case["name"].removesuffix("()")
        identifier = case["nodeIdentifier"].removesuffix("()")
        if (target == "QualificationTests" and method in METHODS
                and identifier == "QualificationTests/" + method):
            identities.append(method)
            status = case.get("result")
            if status not in ("Passed", "Failed", "Skipped", "Expected Failure"):
                status = "Unrecognized"
            seconds = case.get("durationInSeconds")
            duration = seconds if isinstance(seconds, (int, float)) else "unavailable"
            print(f"XCTest {method} {status} seconds={duration}")
    require(len(cases) == len(METHODS) and Counter(identities) == Counter(METHODS),
            "Missing, duplicate or unexpected XCTest identity")
    require(all(case["result"] == "Passed" and not case.get("children") for _, case in cases),
            "Nonpassing or repeated XCTest case")
    require(summary["result"] == "Passed" and summary["totalTestCount"] == len(METHODS)
            and summary["passedTests"] == len(METHODS) and summary["failedTests"] == 0
            and summary["skippedTests"] == 0 and summary["expectedFailures"] == 0,
            "Incomplete or inconsistent XCTest summary")


def check_vcard(data):
    """Independent byte screen for this exact two-record ASCII fixture."""
    require(0 < len(data) <= 65536 and data.endswith(b"\r\n"), "Unexpected vCard length or terminator")
    logical = []
    for line in data[:-2].split(b"\r\n"):
        require(0 < len(line) <= 1024, "Empty or oversize physical line")
        if line.startswith((b" ", b"\t")):
            require(logical and len(line) > 1, "Orphan continuation")
            logical[-1] += line[1:]
        else:
            logical.append(line)
        require(len(logical) <= 28 and len(logical[-1]) <= 2048, "Oversize logical vCard")
    records = []
    current = None
    for raw in logical:
        require(all(32 <= byte < 127 for byte in raw), "Unexpected vCard encoding")
        line = raw.decode("ascii")
        if line.upper() == "BEGIN:VCARD":
            require(current is None and len(records) < 2, "Unexpected record start")
            current = {}
            continue
        require(current is not None, "Unframed vCard content")
        if line.upper() == "END:VCARD":
            records.append(current)
            current = None
            continue
        left, separator, value = line.partition(":")
        key, *params = left.upper().split(";")
        require(separator and value and key not in current and (key == "EMAIL" or not params),
                "Invalid or repeated vCard property")
        current[key] = (value, params)
    require(current is None and len(records) == 2, "Incomplete or wrong vCard count")
    pairs = set()
    versions = set()
    for row in records:
        require(set(row) - {"PRODID"} == {"VERSION", "N", "FN", "ORG", "TITLE", "EMAIL"},
                "Unexpected vCard property inventory")
        version = row["VERSION"][0]
        versions.add(version)
        require(version == "3.0" or (version == "4.0" and next(iter(row)) == "VERSION"),
                "Unrecognized vCard version or order")
        require(row["N"][0] == "Vale;Mira;;;" and row["FN"][0] == "Mira Vale"
                and row["ORG"][0] in ("Cypress Example Works", "Cypress Example Works;"),
                "Changed vCard subject")
        if "PRODID" in row:
            require(re.fullmatch(r"-//Apple Inc\.//(?:iPhone|iOS|iPad|Mac) [A-Za-z0-9. ()_-]{1,64}//EN",
                                 row["PRODID"][0]), "Inspect vCard producer")
        email, parameters = row["EMAIL"]
        labels = []
        for param in parameters:
            if version == "4.0" and param == "PREF=1":
                labels.append("PREF")
            else:
                require(param.startswith("TYPE=") and (version == "3.0" or param == "TYPE=WORK"),
                        "Unexpected email parameter")
                labels.extend(param[5:].split(","))
        require("WORK" in labels and len(labels) == len(set(labels))
                and set(labels) <= {"WORK", "INTERNET", "PREF"}, "Unexpected email label")
        pairs.add((row["TITLE"][0], email))
    require(len(versions) == 1 and pairs == {("Project Lead", "alias1@example.org"),
                                            ("Studio Lead", "alias2@example.org")},
            "Mixed versions or incorrect title and email bindings")
    print(f"B37 structural screen records=2 producerFields={sum('PRODID' in row for row in records)}")
    return versions.pop()


def measurements(console, pattern, count=None):
    # Print complete matches only. No paths, free text, OCR strings or serialized contacts.
    matches = list(re.finditer("^" + pattern + "$", console, re.MULTILINE))
    for match in matches:
        print(match.group())
    if count is not None:
        require(len(matches) == count, "Missing or duplicate " + pattern[:3] + " measurement")
    return [match.groups() for match in matches]


def check_images(console, fixtures):
    size, width, height, digest = measurements(
        console, r"B14 D01 bytes=(\d+) w=(\d+) h=(\d+) hash=([0-9a-f]{64})", 1)[0]
    require((int(size), digest) == fixtures["D01"] and 0 < int(height) < int(width) <= 300,
            "D01 receipt mismatch")
    orientations = measurements(console, r"B14 exif=([1-8]) w=(\d+) h=(\d+) mae=([0-9.eE+-]+)", 8)
    require(len({r[0] for r in orientations}) == 8 and all(
        0 < int(h) < int(w) <= 300 and 0 <= float(mae) < 10 for _, w, h, mae in orientations),
        "Orientation or derivative mismatch")


def check_storage(console, fixtures):
    records = measurements(console, r"B28 inline=(true|false) alias=(P[13]) fixture=(D01|D08-back) "
                                    r"bytes=(\d+) hash=([a-f0-9]{64})", 4)
    expected = {(mode, alias, fixture, str(fixtures[fixture][0]), fixtures[fixture][1])
                for mode in ("true", "false") for alias, fixture in (("P1", "D01"), ("P3", "D08-back"))}
    require(set(records) == expected, "Incorrect reopened fixture or owner")
    observations = measurements(console, r"B41 inline=(true|false) writing=(true|false) "
                                        r"kind=(db|asset|wal|shm|other) observed=(true|false) complete=(true|false)")
    require({(mode, writing) for mode, writing, kind, _, _ in observations if kind == "db"}
            == {(a, b) for a in ("true", "false") for b in ("true", "false")},
            "Missing database protection observations")


def check_pair(console, attachments):
    before, after = measurements(console, r"B37 authBefore=(\d+) authAfter=(\d+)", 1)[0]
    require(before == after == "0", "Unexpected Contacts grant on sterile host")
    count, digest = measurements(console, r"B37 bytes=(\d+) SHA256=([0-9a-f]{64})", 1)[0]
    require(digest in attachments and len(attachments[digest]) == 1, "Missing or duplicate vCard attachment")
    data = attachments[digest][0].read_bytes()
    require(len(data) == int(count), "Wrong vCard byte count")
    version = check_vcard(data)
    v3, v4 = measurements(console, r"B37 version3=(\d+) version4=(\d+)", 1)[0]
    require((v3, v4) == (("2", "0") if version == "3.0" else ("0", "2")), "Version mismatch")


def check_overlay(data):
    """Verify PNG framing and checksums before reporting an overlay receipt."""
    require(data.startswith(b"\x89PNG\r\n\x1a\n"), "Invalid PNG signature")
    offset = 8
    pixels = False
    while offset + 12 <= len(data):
        size, kind = struct.unpack_from(">I4s", data, offset)
        end = offset + 8 + size
        require(end + 4 <= len(data) and
                zlib.crc32(data[offset+4:end]) == struct.unpack_from(">I", data, end)[0],
                "Invalid PNG chunk")
        if offset == 8:
            require(kind == b"IHDR" and size == 13 and struct.unpack_from(">II", data, 16) == (1050, 600),
                    "Unexpected overlay dimensions")
        if kind == b"IDAT" and size:
            pixels = True
        if kind == b"IEND":
            require(size == 0 and pixels and end + 4 == len(data), "Invalid PNG ending")
            return
        offset = end + 4
    raise ReviewRequired("Incomplete PNG")


def overlap(box, field):
    # D01 top-left line bounds frozen before recognition.
    left, top, right, bottom = {"work": (48, 286, 527, 316), "mobile": (48, 346, 557, 376),
                                "email": (48, 406, 430, 444)}[field]
    x, y, w, h = box
    width = max(0, min(x + w, right) - max(x, left))
    height = max(0, min(y + h, bottom) - max(y, top))
    area = width * height
    return area / (w * h + (right - left) * (bottom - top) - area)


def check_vision(console, attachments):
    label = r"B17-D01-v(\d+)-correction-(true|false)-r([123])"
    requests = measurements(console, label + r" observations=(\d+) requestSeconds=([0-9.eE+-]+)", 6)
    versions = {row[0] for row in requests}
    require(len(versions) == 1, "Mixed Vision revisions")
    trials = {(requests[0][0], mode, number) for mode in ("true", "false") for number in "123"}
    require({row[:3] for row in requests} == trials
            and all(math.isfinite(float(r[4])) and float(r[4]) >= 0 for r in requests),
            "Invalid Vision trial set or time")
    overlays = measurements(console, label + r" overlaySHA256=([0-9a-f]{64})", 6)
    require({row[:3] for row in overlays} == trials, "Incorrect overlay trial set")
    for digest, count in Counter(row[3] for row in overlays).items():
        require(digest in attachments and len(attachments[digest]) == count, "Overlay receipt mismatch")
        check_overlay(attachments[digest][0].read_bytes())
    field = label + r" field=(work|mobile|email)"
    rows = measurements(console, field + r" exactCount=(\d+) validBoxes=(\d+) iou=([0-9.eE+-]+) match=(true|false)", 18)
    boxes = measurements(console, field + r" box=([0-9.eE+-]+),([0-9.eE+-]+),([0-9.eE+-]+),([0-9.eE+-]+)")
    require({r[:4] for r in rows} == {(*trial, name) for trial in trials for name in ("work", "mobile", "email")},
            "Unexpected Vision field results")
    require(Counter(r[:4] for r in boxes) == Counter({r[:4]: int(r[5]) for r in rows}),
            "Missing or duplicate Vision geometry")
    first_boxes = {}
    for box in boxes:
        x, y, w, h = map(float, box[4:])
        require(x >= 0 and y >= 0 and w > 0 and h > 0 and x + w <= 1050.000001 and y + h <= 600.000001,
                "Invalid Vision geometry")
        first_boxes.setdefault(box[:4], (x, y, w, h))
    clean = set(trials)
    for row in rows:
        exact, valid, iou, flag = row[4:]
        require(0 <= float(iou) <= 1 and int(valid) <= int(exact), "Invalid Vision result")
        computed = overlap(first_boxes[row[:4]], row[3]) if int(valid) else 0
        require(math.isclose(float(iou), computed, abs_tol=1e-9), "Vision geometry contradicts overlap")
        match = exact == valid == "1" and float(iou) >= 0.50
        require(match == (flag == "true"), "Inconsistent spatial match")
        if not match:
            clean.discard(row[:3])
    totals = measurements(console, r"B17 correction=(true|false) completeTrials=([0-3])/3", 2)
    require(set(totals) == {(m, str(sum(t[1] == m for t in clean))) for m in ("true", "false")}
            and any(n == "3" for _, n in totals), "No verified fixed-setting triple")


def check_evidence(console, directory, fixtures):
    attachments = {}
    for path in directory.rglob("*"):
        if path.is_file() and not path.is_symlink() and path.stat().st_size <= 4 * 1024 * 1024:
            digest = sha256(path.read_bytes()).hexdigest()
            attachments.setdefault(digest, []).append(path)
    failures = []
    for check, arg in ((check_images, fixtures), (check_pair, attachments),
                       (check_storage, fixtures), (check_vision, attachments)):
        try:
            check(console, arg)
        except ReviewRequired as error:
            failures.append(str(error))
    require(not failures, " / ".join(failures))
