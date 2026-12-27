"""Private-by-default console audit. Never print tool text, arbitrary keys, paths or tokens."""
from hashlib import sha256
import json
import math
import os
import re
import selectors
import stat
import subprocess
import time
import unicodedata

LIMIT = 4 * 1024 * 1024
PREFIX = "QTrace6/"
MARK = re.compile(r"QTrace6/([a-zA-Z0-9]+)/([oe])/(open|close)/([a-f0-9]{64})")
RESERVED = re.compile(r"(?:B[0-9]{2}|BCSL2)")
ESCAPES = re.compile(r'\\(?:u([0-9a-fA-F]{4})|([\\/"bfnrt]))')
EXPAND = {'n':'\n', 'r':'\r', 't':'\t', 'f':'\f', 'b':'\b'}
UUID = re.compile(r'\b[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}\b')


class Refusal(ValueError):
    """Only constants controlled by this module may be used as reasons."""


def must(ok, code):
    if not ok:
        raise Refusal(code)


def capture(args, timeout, limit=LIMIT):
    """Bound both pipes during collection, including output from a failing command."""
    deadline = time.monotonic() + timeout
    out, err = bytearray(), bytearray()
    with subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE) as process, selectors.DefaultSelector() as sel:
        try:
            sel.register(process.stdout, selectors.EVENT_READ, out)
            sel.register(process.stderr, selectors.EVENT_READ, err)
            while sel.get_map():
                left = deadline - time.monotonic()
                must(left > 0, "timeout")
                for key, _ in sel.select(left):
                    part = os.read(key.fd, 65536)
                    if not part:
                        sel.unregister(key.fd)
                    else:
                        key.data.extend(part)
                        must(len(out)+len(err) <= limit, "output-limit")
            rc = process.wait(timeout=max(0, deadline-time.monotonic()))
        except subprocess.TimeoutExpired:
            raise Refusal("timeout") from None
        finally:
            if process.poll() is None:
                process.kill()
                process.wait()
    return subprocess.CompletedProcess(args, rc, bytes(out), bytes(err))


def decode(raw):
    must(isinstance(raw, bytes) and len(raw) <= LIMIT, "size")
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeError:
        raise Refusal("encoding") from None
    must("\x00" not in text and "\ufffd" not in text, "encoding")
    return text


def screen(text):
    """Inspect literal, quoted, repeatedly escaped and Unicode-normalized text."""
    must(type(text) is str and len(text) <= LIMIT, "size")
    def unescape(m):
        return chr(int(m[1],16)) if m[1] else EXPAND.get(m[2],m[2])
    original=text
    for depth in range(6):
        view = unicodedata.normalize("NFKC", text)
        view = re.sub(r"\x1b\[[0-9;]*[A-Za-z]", "", view)
        must(not re.search(r'[\x00\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff]',view), "control")
        must(not RESERVED.search(UUID.sub(" ",view)), "reserved")
        must(not re.search(r"B[\x01-\x1f]+(?:[0-9]|CSL)", view), "reserved-control")
        must(not re.search(r"[\ud800-\udfff]",view), "encoding")
        if depth and not original.lstrip().startswith("{") and view.count("QTrace6/")>original.count("QTrace6/"):
            raise Refusal("escaped-marker")
        if "\\" not in text:
            return
        plain = ESCAPES.sub(unescape,text)
        if plain == text:
            must(not re.search(r"\\u(?![0-9A-Fa-f]{4})",text), "escape")
            return
        text = plain
    raise Refusal("escape-depth")


def unique(pairs):
    obj = {}
    for k,v in pairs:
        must(k not in obj,"duplicate-key")
        obj[k] = v
    return obj


def structured(text):
    def bad(_):
        raise Refusal("numeric")
    try:
        return json.loads(text,object_pairs_hook=unique,parse_constant=bad)
    except Refusal:
        raise
    except (TypeError, ValueError, RecursionError, OverflowError):
        raise Refusal("json") from None


def availability(raw):
    must(len(raw) <= 65536, "inventory-limit")
    text = decode(raw)
    screen(text)
    data = structured(text)
    if type(data) is dict:
        print("Inventory keys",len(data),"logs",len(data["logs"]) if type(data.get("logs")) is list else -1)
    flags = {"hasCoverage","hasDiagnostics","hasTestResults"}
    must(type(data) is dict and set(data)==flags|{"logs"} and
         all(type(data[k]) is bool for k in flags), "inventory-schema")
    logs = data["logs"]
    must(type(logs) is list and 0 < len(logs) <= 3 and
         all(x in ("console","action","build") for x in logs) and len(logs)==len(set(logs)),
         "log-inventory")
    must(data["hasTestResults"] and data["hasDiagnostics"] and "action" in logs, "missing-capability")
    return "console" in logs


def payload(raw):
    """Only the explicitly classified shapes may carry a positive coverage record."""
    text = decode(raw)
    must(text.strip() and text.endswith("\n"), "empty-or-truncated")
    screen(text)
    if not text.lstrip().startswith(("{","[",'"')):
        return text
    obj = structured(text)
    if type(obj) is dict:
        print("Console keys",len(obj),"items",len(obj["items"]) if type(obj.get("items")) is list else -1)
    must(type(obj) is dict and set(obj)=={"items"} and type(obj["items"]) is list,
         "console-schema")
    must(0 < len(obj["items"]) <= 8192,"item-count")
    chunks = []
    lanes = {"stdout":[], "stderr":[]}
    for item in obj["items"]:
        must(type(item) is dict and set(item) in ({"kind","content"},{"kind","content","timestamp"}),
             "item-schema")
        must(item["kind"] in ("output","stdout","stderr") and
             type(item["content"]) is str and 0 < len(item["content"]) <= 65536, "item-type")
        if "timestamp" in item:
            ts=item["timestamp"]
            must(type(ts) in (int,float) and 0<=ts<=1e11 and math.isfinite(ts),"timestamp")
        screen(item["content"])
        chunks.append(item["content"])
        if item["kind"] in lanes:
            lanes[item["kind"]].append(item["content"])
    for lane,parts in lanes.items():
        if parts:
            stream="".join(parts)
            screen(stream)
            must(stream.endswith("\n"),"truncated-lane")
            for line in stream.splitlines():
                if "QTrace6" in line:
                    marker=MARK.fullmatch(line)
                    must(marker and marker[2]==("o" if lane=="stdout" else "e"),"lane")
    # A single logical line can span multiple tool items.
    must(not any(lanes.values()) or (all(lanes.values()) and
         len(chunks)==sum(map(len,lanes.values()))),"lane-schema")
    return "".join(chunks)


def challenge(device, method, lane, edge, receipt=""):
    data = "|".join(("QTrace6", device.lower(), method, lane, edge, receipt))
    return sha256(data.encode("ascii")).hexdigest()


def records(text, device, methods):
    must(text and text.endswith("\n") and len(text)<=LIMIT, "truncated")
    screen(text)
    rows = text.split("\n")
    must(len(rows)<=32769,"line-count")
    active = {}
    order = {"o":[], "e":[]}
    closed = {}
    for row in rows:
        must(len(row)<=65536, "line-size")
        line=row.removesuffix("\r")
        must("\r" not in line and "\x1b" not in line,"control")
        if "QTrace6" not in line:
            # No unknown structured substream hidden among plain records.
            must(not line.lstrip().startswith(("{","[",'"')), "mixed-schema")
            continue
        match = MARK.fullmatch(line)
        must(match and match[1] in methods,"canary-format")
        name,lane,edge,token = match.groups()
        key = (name,lane)
        if edge=="open":
            must(lane not in active and key not in closed, "duplicate-open")
            must(token==challenge(device,name,lane,edge), "scope")
            active[lane]=name
            order[lane].append(name)
        else:
            must(active.pop(lane,None)==name and key not in closed,"unpaired")
            closed[key]=token
    must(not active and set(closed)=={(m,c) for m in methods for c in "oe"}, "coverage")
    must(order["o"]==order["e"], "method-order")
    return closed


CASE = re.compile(r"Test Case '-\[QualificationTests\.QualificationTests ([a-zA-Z0-9]+)\]' "
                  r"(started|passed \([0-9]{1,6}\.[0-9]{1,9} seconds\))\.")


def case_spans(text, methods):
    """Nonparallel hosted XCTest. Require its own boundaries as well as the two marker lanes."""
    running, completed, suite = None, set(), 0
    lines=text.splitlines()
    print("Host boundaries",sum(l.startswith("Test Case '") for l in lines),
          "markers",sum(l.startswith(PREFIX) for l in lines))
    for line in lines:
        if line.startswith("Test Suite 'All tests'"):
            if line.startswith("Test Suite 'All tests' started at "):
                must(suite==0, "suite-order")
                suite=1
            else:
                must(line.startswith("Test Suite 'All tests' passed at ") and suite==1 and
                     running is None and completed==set(methods), "suite-end")
                suite=2
        elif line.startswith("Test Case "):
            match=CASE.fullmatch(line)
            must(suite==1 and match and match[1] in methods,"case-schema")
            name=match[1]
            if match[2]=="started":
                must(running is None and name not in completed, "case-start")
                running=name
            else:
                must(running==name,"case-end")
                completed.add(name)
                running=None
        elif line.startswith(PREFIX):
            match=MARK.fullmatch(line)
            must(match and match[1]==running,"case-attribution")
    must(suite==2 and completed==set(methods),"incomplete-suite")


def bind(tokens, device, methods, groups):
    must(type(tokens) is dict and set(tokens)=={(m,c) for m in methods for c in "oe"},"coverage")
    for method in methods:
        raw = groups[method]["BCSL-"+method+".txt"]
        for lane in "oe":
            must(tokens[(method,lane)]==challenge(device,method,lane,"close",sha256(raw).hexdigest()),
                 "receipt-binding")


def host_output(directory):
    """Never read arbitrary diagnostics. Permit exactly one flat host transcript."""
    must(directory.is_dir() and not directory.is_symlink(), "diagnostic-root")
    names = {"StandardOutputAndStandardError.txt",
             "StandardOutputAndStandardError-org.example.bcsl0b.smokehost.txt"}
    paths, todo, entries = [], [(directory,0)], 0
    while todo:
        base,depth=todo.pop()
        must(depth<=12,"depth")
        for path in base.iterdir():
            entries+=1
            must(entries<=2048 and not path.is_symlink(), "layout")
            mode=path.lstat().st_mode
            if stat.S_ISDIR(mode):
                todo.append((path,depth+1))
            else:
                must(stat.S_ISREG(mode),"diagnostic-file")
                if path.name.casefold().startswith("standardoutputandstandarderror"):
                    must(path.name in names,"host-name")
                    paths.append(path)
    print("Host transcript count",len(paths),"generic",
          sum(p.name=="StandardOutputAndStandardError.txt" for p in paths))
    must(len(paths)==1, "host-count")
    p=paths[0]
    with p.open("rb") as f:
        meta=os.fstat(f.fileno())
        must(meta.st_nlink==1 and 0<meta.st_size<=LIMIT, "host-size")
        raw=f.read(LIMIT+1)
        must(len(raw)==meta.st_size,"host-read")
    return raw


def tool_result(result, *, allow_empty=False):
    err=decode(result.stderr)
    screen(err)
    must("QTrace6" not in err,"unexpected-marker")
    screen(decode(result.stdout))
    if result.returncode:
        low=(err+"\n"+decode(result.stdout)).lower()
        if any(s in low for s in ("unknown option","unknown subcommand","unrecognized option","unexpected argument")):
            raise Refusal("unsupported")
        if any(s in low for s in ("no console log","no diagnostics","not available","not supported")):
            raise Refusal("unavailable")
        raise Refusal("tool-failed")
    must(allow_empty or result.stdout.strip(),"empty")
    return result.stdout


def collect(result, bundle, destination, device, methods, invoke):
    """Read independent channels even when one fails. No substitution after a failure."""
    failed, channels = [], []
    def probe(name, op):
        try:
            answer = op()
            print("Console",name,"ok")
            return answer
        except Refusal as error:
            reason=str(error)
        except (ValueError, OSError, TimeoutError, TypeError, RecursionError, OverflowError):
            reason="input-error"
        failed.append(name)
        print("Console",name,"refused",reason)
        return None

    def direct():
        out, err=decode(result.stdout),decode(result.stderr)
        for text in (out,err):
            screen(text)
            must(not text.lstrip().startswith(("{","[",'"')), "unexpected-raw-schema")
            must(not re.search(r'(?m)^\s*(?:\{|\[\s*[{"\]]|")',text), "mixed-schema")
        must(out.strip() or err.strip(), "empty")
        must(all(not t or t.endswith("\n") for t in (out,err)),"truncated")
        combined=out+"\n"+err
        must(result.returncode==0 and re.search(r"(?m)^\*\* TEST(?: EXECUTE)? SUCCEEDED \*\*\s*$",combined),
             "test-termination")
        if "QTrace6" in combined:
            return records(combined,device,methods)

    raw=probe("test-output",direct)
    if raw is not None:
        channels.append(raw)
    def capabilities():
        usage=tool_result(invoke("get","log","--help"))
        must(b"--type" in usage and b"console" in usage and b"--path" in usage, "log-help")
        usage=tool_result(invoke("export","diagnostics","--help"))
        must(b"--path" in usage and b"--output-path" in usage,"export-help")
    probe("installed-help",capabilities)
    advertised=probe("inventory",lambda:availability(tool_result(
        invoke("get","content-availability","--path",bundle))))
    if advertised is not None:
        print("Console advertised",advertised)
    def host():
        tool_result(invoke("export","diagnostics","--path",bundle,"--output-path",destination),allow_empty=True)
        transcript=payload(host_output(destination))
        # Preserve both diagnostics even if one gate fails.
        tokens=probe("host-markers",lambda:records(transcript,device,methods))
        probe("host-XCTest",lambda:case_spans(transcript,methods))
        must(tokens and "host-XCTest" not in failed,"host-incomplete")
        return tokens
    host_rows=probe("host",host)
    if host_rows is not None:
        channels.append(host_rows)
    if advertised is not False:
        dedicated=probe("result-log",lambda:records(payload(tool_result(
            invoke("get","log","--type","console","--path",bundle))),device,methods))
        if dedicated is not None:
            channels.append(dedicated)
    if channels and any(c!=channels[0] for c in channels):
        print("Console channel disagreement")
        failed.append("disagreement")
    must(not failed and channels, "unverified")
    print("Console paired markers",len(channels[0]),"channels",len(channels))
    return channels[0]
