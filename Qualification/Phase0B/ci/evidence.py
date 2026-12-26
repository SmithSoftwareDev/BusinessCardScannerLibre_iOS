"""Read only the expected XCTest identities and synthetic measurements from local results."""

from collections import Counter
from hashlib import sha256
import math
import re
import json
from pathlib import Path
import raster


def reject_unattributed(text):
    # Bxx lines belong in named per-method attachments only.
    require(not re.search(r"(?m)(?:^\s*(?:B[0-9]{2}|BCSL2)|\s(?:B[0-9]{2}(?=[\s-]|$)|BCSL2\b))",text),
            "Unattributed reserved output")


METHODS = (
    "testSelectedFixtureAndDerivative",
    "testDetachedVCardCountAndLabelsSmoke",
    "testCoreDataInlineOrExternalRoundTrip",
    "testVisionCleanD01Smoke",
    "testReceiptReopenBoundaries",
    "testImageInputRefusals",
)


class ReviewRequired(Exception):
    """Messages are fixed by the harness, never taken from an Xcode diagnostic."""


def require(condition, message):
    if not condition:
        raise ReviewRequired(message)


class Incomplete(ReviewRequired):
    """Missing or non-decisive evidence, including unresolved assertions."""


class BuildFailure(ReviewRequired):
    """Explicit compilation or build error without printing the raw diagnostic."""


class BehaviorMismatch(ReviewRequired):
    """A measured invariant was violated."""


class Capability(ReviewRequired):
    """The test environment did not expose a required capability."""


def method_url(method):
    return "test://com.apple.xcode/BCSLTrials/QualificationTests/QualificationTests/" + method


def test_cases(nodes, target=None):
    require(type(nodes) is list and bool(nodes), "Missing test nodes")
    for node in nodes:
        kind = node["nodeType"]
        bundle = target
        require(kind in ("Test Plan", "Unit test bundle", "Test Suite", "Test Case"),
                "Unsupported test topology or repetition")
        if kind == "Unit test bundle":
            require(target is None, "Nested bundle")
            bundle = node["name"].removesuffix(".xctest")
        if kind == "Test Case":
            yield bundle, node
        else:
            require(node.get("result","Passed") in ("Passed","Failed","Skipped","Unknown"),
                    "Unexpected parent result")
            yield from test_cases(node["children"], bundle)


def signals(method, case):
    # A source-tagged assertion is distinct from a command error or an arbitrary XCTest failure.
    outcomes = set()
    for child in case.get("children", []):
        if child.get("nodeType") != "Failure Message":
            continue
        location = child.get("sourceLocation", {})
        line = location.get("lineNumber")
        if (type(line) is not int or not 0 < line <= 2000 or
                Path(location.get("filePath", "")).name != "QualificationTests.swift"):
            continue
        print("Assertion source",method,"QualificationTests.swift",line)
        marker = re.fullmatch(r"(?:failed - |XCTFail failed - )?QualificationSignal "
                              r"(visionRevision|visionLanguage|visionOperation|visionTriple|overlayReplay|"
                              r"binding|storeInvariant|storeOperation|cleanup|detach|inputDecision)"
                              r"(?: (?:inline|external)(?: (?:beforeSave|afterSave|reassign|delete))?)?",
                              child.get("name",""))
        if not marker:
            continue
        tag = marker[1]
        permitted = {METHODS[3]:{"visionRevision","visionLanguage","visionOperation","visionTriple","overlayReplay"},
                     METHODS[2]:{"binding","storeInvariant","storeOperation"},
                     METHODS[4]:{"binding","storeInvariant","storeOperation","cleanup","detach"},
                     METHODS[5]:{"inputDecision"}}
        if tag in permitted.get(method,set()):
            print("Failure signal",method,tag)
            outcomes.add(tag)
    return outcomes


def check_tests(report, summary, udid, version, *, observed=None):
    devices = report["devices"]
    require(len(devices) == 1 and devices[0]["deviceId"].lower() == udid.lower()
            and devices[0]["osVersion"] == version, "Unexpected test destination")
    cases = list(test_cases(report["testNodes"]))
    identities = []
    times = {}
    for target,case in cases:
        method = case["name"].removesuffix("()")
        identifier = case["nodeIdentifier"].removesuffix("()")
        if (target == "QualificationTests" and method in METHODS and identifier == "QualificationTests/"+method):
            if "nodeIdentifierURL" in case:
                require(case["nodeIdentifierURL"].removesuffix("()")==method_url(method),"Leaf URL mismatch")
            identities.append(method)
            status = case.get("result")
            if status not in ("Passed","Failed","Skipped","Expected Failure"):
                status = "Unrecognized"
            seconds = case.get("durationInSeconds")
            valid = type(seconds) in (float,int) and 0 <= seconds <= 480 and math.isfinite(seconds)
            if valid:
                times[method] = seconds
            print("XCTest", method, status, "seconds="+str(seconds if valid else "unavailable"))
    require(len(cases)==len(METHODS) and Counter(identities)==Counter(METHODS),
            "Missing, duplicate or unexpected XCTest identity")
    for k in ("totalTestCount","passedTests","failedTests","skippedTests","expectedFailures"):
        require(type(summary.get(k)) is int and 0<=summary[k]<=6, "Invalid summary count")
    if "devicesAndConfigurations" in summary:
        entries=summary["devicesAndConfigurations"]
        require(len(entries)==1 and entries[0]["device"]["deviceId"].lower()==udid.lower(),
                "Summary destination mismatch")
        config=entries[0].get("testPlanConfiguration",{})
        require(config.get("configurationName","Test Scheme Action")=="Test Scheme Action","Summary configuration")
    if "testFailures" in summary and summary["result"]=="Passed":
        require(summary["testFailures"]==[], "Failures in passing summary")
    failed = [(c["name"].removesuffix("()"),c) for _,c in cases if c["result"]=="Failed"]
    if observed is not None and len(times)==len(METHODS) and sum(times.values())<=480:
        observed.update(times)
    if failed:
        tags=set()
        for method,c in failed:
            tags.update(signals(method,c))
        require(summary["result"]=="Failed" and summary["failedTests"]==len(failed),
                "Inconsistent failure inventory")
        if tags & {"binding","inputDecision"}:
            raise BehaviorMismatch("Native invariant assertion failed")
        if tags & {"visionRevision","visionLanguage"}:
            raise Capability("Unsupported recognition revision or locale")
        if tags & {"overlayReplay","detach","cleanup"}:
            raise ReviewRequired("Probe instrumentation failed")
        raise Incomplete("Failed XCTest needs independent triage")
    if any(c["result"]!="Passed" for _,c in cases):
        raise Incomplete("Nonpassing or unrecognized XCTest")
    require(all(c.get("children",[])==[] for _,c in cases),"Repeated or non-leaf XCTest")
    def passed(nodes):
        return all(c.get("result","Passed")=="Passed" and passed(c.get("children",[])) for c in nodes)
    require(passed(report["testNodes"]),"Contradictory parent outcome")
    require(len(times)==len(METHODS) and sum(times.values())<=480,"Invalid XCTest time")
    require(summary["result"]=="Passed" and summary["totalTestCount"]==len(METHODS)
            and summary["passedTests"]==len(METHODS) and summary["failedTests"]==0
            and summary["skippedTests"]==0 and summary["expectedFailures"]==0,
            "Incomplete or inconsistent XCTest summary")
    return times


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


class Records:
    """Consume an attributed attachment exactly once. Do not mine a combined console."""
    def __init__(self, text):
        require(0 < len(text) <= 32768 and text.endswith("\n"), "Missing or large receipt")
        self.left = text[:-1].split("\n")
        require(len(self.left) <= 128 and all(re.fullmatch(r"[ -~]{1,300}", s) for s in self.left),
                "Unsafe or empty receipt row")

    def finish(self):
        require(not self.left, "Unexpected or malformed evidence row")


def measurements(console, pattern, count=None):
    hits, rest = [], []
    for line in console.left:
        m = re.fullmatch(pattern.replace(r"\d+", r"\d{1,9}"), line)
        if m:
            hits.append(m.groups())
            print(line)
        else:
            rest.append(line)
    console.left = rest
    if count is not None:
        require(len(hits) == count, "Wrong receipt count")
    return hits


def check_images(console, fixtures):
    size, width, height, digest = measurements(
        console, r"B14 D01 bytes=(\d+) w=(\d+) h=(\d+) hash=([0-9a-f]{64})", 1)[0]
    require((int(size), digest) == fixtures["D01"] and (int(width), int(height)) == (300, 171),
            "D01 receipt mismatch")
    orientations = measurements(console, r"B14 exif=([1-8]) w=(\d+) h=(\d+) mae=([0-9.eE+-]+)", 8)
    require(len({r[0] for r in orientations}) == 8 and all(
        (int(w), int(h)) == (300, 171) and 0 <= float(mae) < 10 for _, w, h, mae in orientations),
        "Orientation or derivative mismatch")


def check_storage(console, fixtures):
    records = measurements(console, r"B28 inline=(true|false) alias=(P[13]) fixture=(D01|D08-back) "
                                    r"bytes=(\d+) hash=([a-f0-9]{64})", 4)
    expected = {(mode, alias, fixture, str(fixtures[fixture][0]), fixtures[fixture][1])
                for mode in ("true", "false") for alias, fixture in (("P1", "D01"), ("P3", "D08-back"))}
    require(set(records) == expected, "Incorrect reopened fixture or owner")
    observations = measurements(console, r"B41 inline=(true|false) writing=(true|false) "
        r"kind=(db|wal|shm|assetA|assetB) state=(recognized|missing|unsupported|accessError|unknown|fileAbsent) "
        r"class=(complete|firstUnlock|unlessOpen|none|whenInactive|unavailable) backup=(excluded|eligible|unreported|error)", 16)
    expected = {(a,b,k) for a in ("true","false") for b in ("true","false")
                for k in (["db","wal","shm"] + (["assetA","assetB"] if a == "false" else []))}
    require({r[:3] for r in observations} == expected, "Protection inventory incomplete")
    unknown = False
    weak = False
    for mode,writing,kind,state,cls,backup in observations:
        require((state == "recognized") == (cls != "unavailable"), "Inconsistent class state")
        if state == "fileAbsent":
            require(kind in ("wal","shm") and backup == "unreported", "Missing required file")
        if state == "accessError":
            require(backup == "error", "Inconsistent access state")
        weak |= state == "recognized" and cls != "complete"
        unknown |= state != "recognized" or backup in ("unreported","error")
    if any(r[3]=="accessError" for r in observations):
        raise ReviewRequired("Protection attribute access error")
    if weak:
        raise BehaviorMismatch("Observed protection differs from requested complete")
    return "UNRESOLVED" if unknown else "ATTRIBUTES_ONLY"


def check_pair(console, attachments):
    before, after = measurements(console, r"B37 authBefore=(\d+) authAfter=(\d+)", 1)[0]
    require(before == after == "0", "Unexpected Contacts grant on sterile host")
    count, digest = measurements(console, r"B37 bytes=(\d+) SHA256=([0-9a-f]{64})", 1)[0]
    require(set(attachments) == {"B37-synthetic-pair.bin"}, "Wrong vCard attachment")
    data = attachments["B37-synthetic-pair.bin"]
    require(sha256(data).hexdigest() == digest, "vCard digest mismatch")
    require(len(data) == int(count), "Wrong vCard byte count")
    version = check_vcard(data)
    v3, v4 = measurements(console, r"B37 version3=(\d+) version4=(\d+)", 1)[0]
    require((v3, v4) == (("2", "0") if version == "3.0" else ("0", "2")), "Version mismatch")


def check_overlay(data, source, targets, boxes, profile=None):
    try:
        pixels = raster.rgb(data,profile)
        expected = raster.annotated(source, targets, boxes)
    except ValueError:
        raise ReviewRequired("Overlay format or decoding error") from None
    if pixels != expected:
        print("Overlay changed channels",sum(x!=y for x,y in zip(pixels,expected)))
        raise ReviewRequired("Overlay pixels differ from source and geometry")


def overlap(box, field):
    # D01 top-left line bounds frozen before recognition.
    left, top, right, bottom = {"work": (48, 286, 527, 316), "mobile": (48, 346, 557, 376),
                                "email": (48, 406, 430, 444)}[field]
    x, y, w, h = box
    width = max(0, min(x + w, right) - max(x, left))
    height = max(0, min(y + h, bottom) - max(y, top))
    area = width * height
    return area / (w * h + (right - left) * (bottom - top) - area)


def check_vision(console, attachments, duration):
    label = r"B17-D01-v(\d+)-correction-(true|false)-r([123])"
    requests = measurements(console, label + r" observations=(\d+) requestSeconds=([0-9.eE+-]+)", 6)
    versions = {row[0] for row in requests}
    require(versions == {"3"}, "Unexpected Vision revision")
    trials = {(requests[0][0], mode, number) for mode in ("true", "false") for number in "123"}
    require({row[:3] for row in requests} == trials
            and all(math.isfinite(float(r[4])) and float(r[4]) >= 0 for r in requests),
            "Invalid Vision trial set or time")
    overlays = measurements(console, label + r" overlaySHA256=([0-9a-f]{64})", 6)
    require({row[:3] for row in overlays} == trials, "Incorrect overlay trial set")
    require(sum(float(r[4]) for r in requests) <= duration + 0.001, "Request time exceeds test")
    require(len(attachments) == 6, "Missing or duplicate attachment")
    observed = {r[:3]:int(r[3]) for r in requests}
    for t in trials:
        require(0 <= observed[t] <= 1000, "Unexpected observation count")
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
    root = Path(__file__).resolve().parents[1]
    source = (root / "next_native/D01.bin").read_bytes()
    truth = json.loads((root / "truth/images.json").read_text())
    ref = next(r for r in truth if r["bundled"] == "D01.bin")
    require(sha256(source).hexdigest() == ref["sha256"], "Changed reference")
    guides = [(l,t,r-l,b-t) for l,t,r,b in ref["printed_boxes"][4:7]]
    require(all(overlap(box, field) == 1 for box,field in zip(guides, ("work","mobile","email"))),
            "Frozen box disagreement")
    traces = measurements(console, label + r" baseRGBA=([0-9a-f]{64}) profile=([0-9a-f]{64}|none) roundtrip=(true|false)",6)
    require({r[:3] for r in traces}==trials and len({r[4] for r in traces})==1, "Inconsistent image pipeline")
    actual = raster.rgb(source)
    original = raster.rgba_digest(actual)
    if any(r[3]!=original for r in traces):
        flipped = raster.rgba_digest(b"".join(actual[i:i+3150] for i in range(len(actual)-3150,-1,-3150)))
        print("Native base disagreement, vertical inversion",all(r[3]==flipped for r in traces))
        raise ReviewRequired("D01 base rendering mismatch")
    require(all(r[5]=="true" for r in traces),"Native PNG replay mismatch")
    for version,mode,num,digest in overlays:
        t = (version,mode,num)
        require(sum(int(r[4]) for r in rows if r[:3] == t) <= observed[t],
                "More exact top results than observations")
        name = f"B17-D01-v{version}-correction-{mode}-r{num}.png"
        require(name in attachments and sha256(attachments[name]).hexdigest() == digest,
                "Missing or misattributed overlay")
        found = [tuple(map(float, b[4:])) for b in boxes if b[:3] == t]
        check_overlay(attachments[name], source, guides, found, traces[0][4])
    totals = measurements(console, r"B17 correction=(true|false) completeTrials=([0-3])/3", 2)
    require(set(totals) == {(m, str(sum(t[1] == m for t in clean))) for m in ("true", "false")},
            "Inconsistent trial summary")
    if not any(n == "3" for _, n in totals):
        raise BehaviorMismatch("No verified fixed-setting triple")


def no_duplicates(items):
    out = {}
    for key, value in items:
        require(key not in out, "Duplicate JSON key")
        out[key] = value
    return out


UUID = r"[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}"
GROUP = {"testIdentifier","testIdentifierURL","attachments"}
ENTRY = {"configurationName","deviceId","deviceName","exportedFileName",
         "isAssociatedWithFailure","suggestedHumanReadableName","timestamp"}


def matches_name(name, key):
    if name == key:
        return True
    stem,ext=key.rsplit(".",1)
    token=r"_(?:0|[1-9][0-9]?)_"+UUID
    suffix={"txt":"txt|text","png":"png","bin":"bin|dat|data"}[ext]
    return bool(re.fullmatch(re.escape(key)+token+r"(?:\.(?:"+suffix+r"))?",name)
                or re.fullmatch(re.escape(stem)+token+r"\."+ext,name))


def describe_export(directory,device):
    # Count known shapes only. Never log an arbitrary path, test string, configuration or device.
    manifest=directory/"manifest.json"
    require(not directory.is_symlink() and not manifest.is_symlink() and manifest.is_file()
            and manifest.stat().st_nlink==1 and 0<manifest.stat().st_size<=256*1024,
            "Missing bounded attachment manifest")
    groups=json.loads(manifest.read_bytes(),object_pairs_hook=no_duplicates)
    require(type(groups) is list,"Unsupported attachment root")
    print("Attachment groups",len(groups))
    for g in groups[:8]:
        if type(g) is not dict or type(g.get("attachments")) is not list:
            print("Unrecognized group shape")
            continue
        keys=g["attachments"]
        valid=[a for a in keys if type(a) is dict]
        ident = str(g.get("testIdentifier","")).removesuffix("()")
        method = ident.split("/")[-1]
        correct = method in METHODS and ident == "QualificationTests/"+method
        url=str(g.get("testIdentifierURL","")).removesuffix("()")
        print("Method slot",METHODS.index(method)+1 if correct else 0,
              "URL",correct and url==method_url(method),"scheme",url.startswith("test://com.apple.xcode/"),
              "targetSuffix",correct and url.endswith("/QualificationTests/"+ident))
        print("Group shape",set(g)==GROUP,"entries",len(keys),"fullFields",sum(set(a)==ENTRY for a in valid),
              "sameDevice",sum(str(a.get("deviceId","")).lower()==device.lower() for a in valid),
              "defaultConfiguration",sum(a.get("configurationName")=="Test Scheme Action" for a in valid),
              "failed",sum(a.get("isAssociatedWithFailure") is True for a in valid))
    return groups


def export_by_test(directory,device):
    groups=describe_export(directory,device)
    require(len(groups)==len(METHODS),"Attachment group count")
    used, mapped, device_names = {"manifest.json"}, {}, set()
    for group in groups:
        require(set(group)==GROUP,"Unsupported attachment group schema")
        ident = group["testIdentifier"].removesuffix("()")
        method = ident.split("/")[-1]
        require(method in METHODS and ident=="QualificationTests/"+method and method not in mapped,
                "Attachment method mismatch")
        require(group["testIdentifierURL"].removesuffix("()")==method_url(method),
                "Attachment identifier URL mismatch")
        expected={"BCSL-"+method+".txt"}
        if method == METHODS[1]:
            expected.add("B37-synthetic-pair.bin")
        if method == METHODS[3]:
            expected.update(f"B17-D01-v3-correction-{m}-r{n}.png"
                            for m in ("true","false") for n in "123")
        bucket={}
        entries=group["attachments"]
        require(type(entries) is list and len(entries)==len(expected),"Attachment count")
        for entry in entries:
            require(set(entry)==ENTRY,"Unsupported attachment metadata")
            require(entry["deviceId"].lower()==device.lower() and entry["configurationName"]=="Test Scheme Action"
                    and entry["isAssociatedWithFailure"] is False, "Attachment destination or failure mismatch")
            require(type(entry["deviceName"]) is str and bool(entry["deviceName"].strip()),"Missing device name")
            device_names.add(entry["deviceName"])
            seconds=entry["timestamp"]
            require(type(seconds) in (int,float) and 0<seconds<1e11, "Invalid attachment timestamp")
            filename=entry["exportedFileName"]
            name=entry["suggestedHumanReadableName"]
            require(re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,249}",filename)
                    and filename.casefold() not in {x.casefold() for x in used}, "Duplicate or unsafe attachment path")
            keys=[k for k in expected if matches_name(name,k)]
            if len(keys)!=1:
                print("Name shape",method,"suffixUUID",bool(re.search(UUID,name)),
                      "knownStem",any(name.startswith(k.rsplit(".",1)[0]) for k in expected),
                      "extension",next((x for x in ("txt","png","bin","data","dat") if name.endswith("."+x)),"other"))
                raise ReviewRequired("Unexpected attachment name")
            require(keys[0] not in bucket,"Repeated attachment")
            key=keys[0]
            used.add(filename)
            p=directory/filename
            require(not p.is_symlink() and p.is_file() and p.stat().st_nlink==1
                    and 0<p.stat().st_size<=(4*1024*1024 if key.endswith(".png") else 65536),
                    "Invalid exported attachment")
            bucket[key]=p.read_bytes()
        require(set(bucket)==expected,"Attachment inventory")
        mapped[method]=bucket
    require(len(device_names)==1 and {p.name for p in directory.iterdir()}==used,"Unattributed attachment")
    return mapped


def check_reopens(records):
    rows = measurements(records, r"B29 inline=(true|false) boundary=(beforeSave|afterSave|reassign|delete) "
                        r"generation=([12]) receipts=([12]) owner=(R1|R2|absent) exact=(true|false) sameStore=(true|false) checkedFiles=([012])",8)
    expected = {(mode,stage,generation,generation,owner,"true","true",
                 "0" if mode=="true" else "1" if stage=="delete" else "2") for mode in ("true","false")
                for stage,generation,owner in (("beforeSave","1","R1"),("afterSave","2","R1"),
                                              ("reassign","2","R2"),("delete","2","absent"))}
    require(set(rows)==expected,"Reopen receipts disagree")


def check_inputs(records):
    rows = measurements(records, r"B14 case=(valid|empty|truncated|garbage|oversized) decision=(allow|refuse)",5)
    require(set(rows)=={(k,"allow" if k=="valid" else "refuse")
                        for k in ("valid","empty","truncated","garbage","oversized")}, "Input screen mismatch")


def check_evidence(directory, fixtures, times, device, *, credit=True):
    groups = export_by_test(directory,device)
    checks = (lambda r,a:check_images(r,fixtures),check_pair,lambda r,a:check_storage(r,fixtures),
              lambda r,a:check_vision(r,a,times[METHODS[3]]),
              lambda r,a:check_reopens(r),lambda r,a:check_inputs(r))
    failures = []
    for method, check in zip(METHODS,checks,strict=True):
        try:
            data = groups[method].copy()
            raw = data.pop("BCSL-"+method+".txt").decode("ascii")
            header, sep, text = raw.partition("\n")
            require(sep and header=="BCSL2 "+method, "Wrong receipt owner")
            records = Records(text)
            state = check(records,data)
            records.finish()
            if state:
                print("B41",state,"device acceptance withheld")
                if state=="UNRESOLVED":
                    print("B41 INSUFFICIENT_EVIDENCE unresolved attribute or backup observation")
            print("Verified receipt" if credit else "Diagnostic receipt only",method)
        except BehaviorMismatch as exc:
            print("Behavior mismatch",method)
            failures.append(exc)
        except (ReviewRequired, ValueError, OverflowError, KeyError, TypeError) as exc:
            print("Evidence incomplete",method, str(exc) if isinstance(exc,ReviewRequired) else type(exc).__name__)
            failures.append(exc)
    if failures:
        if any(isinstance(exc,BehaviorMismatch) for exc in failures):
            raise BehaviorMismatch("Native measurement mismatch")
        raise ReviewRequired("Evidence incomplete")
