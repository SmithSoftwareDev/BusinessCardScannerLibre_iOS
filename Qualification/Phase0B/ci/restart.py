# SPDX-License-Identifier: AGPL-3.0-only
"""Bounded disposable simulator protocol. No authorization or guest selection via arguments."""
from contextlib import closing
from pathlib import Path
import hashlib
import json
import os
import plistlib
import re
import select
import shutil
import stat
import subprocess
import sys
import time
import uuid
from tempfile import TemporaryDirectory

import qualify as q
from launch_gate import Gate, Invalid

BUNDLE = "org.example.bcsl.restartprobe"
ROOT = q.ROOT
SOURCE = ROOT / "restart"
ASSETS = ("D01", "D08-back", "orientation-1")
# ID, storage, operation, barrier, recovered state, receipts, live cards, live bytes
MATRIX = (
    ("R01", "inline", "replace", "metadata", "seed", 2, 2, 69469),
    ("R02", "inline", "replace", "receipt", "seed", 2, 2, 69469),
    ("R03", "inline", "replace", "committed", "replace", 3, 2, 104202),
    ("R06", "inline", "assign", "committed", "assign", 3, 2, 69469),
    ("R09", "inline", "delete", "committed", "delete", 3, 1, 21504),
    ("R15", "external", "replace", "placed", "seed", 2, 2, 69469),
    ("R16", "external", "replace", "metadata", "seed", 2, 2, 69469),
    ("R17", "external", "replace", "receipt", "seed", 2, 2, 69469),
    ("R18", "external", "replace", "committed", "replace", 3, 2, 104202),
    ("R25", "external", "assign", "committed", "assign", 3, 2, 69469),
    ("R28", "external", "delete", "committed", "delete", 3, 1, 21504),
)
ROLES = ("seed", "writer", "reader", "audit")
LEVELS = {"complete", "unlessOpen", "afterFirstUnlock", "whenInactive", "none",
          "missing", "unknown", "unsupported", "access"}
FLAGS = {"eligible", "excluded", "access", "unavailable"}
DB = "library.sqlite"
FIX = {a: (ROOT / "next_native" / (a + ".bin")).read_bytes() for a in ASSETS}
STEP = "inventory"


class Missing(Exception):
    pass


class Mismatch(Exception):
    pass


def require(value):
    if not value:
        raise Missing()


def digest(blob):
    return hashlib.sha256(blob).hexdigest()


def canonical(v):
    return json.dumps(v, sort_keys=True, allow_nan=False, separators=(",", ":")).encode()


def unique(pairs):
    require(len(pairs) == len(dict(pairs)))
    return dict(pairs)


def write_once(path, body):
    with path.open("xb") as f:
        f.write(body)
        f.flush()
        os.fsync(f.fileno())


def identity(path):
    st = path.lstat()
    require(stat.S_ISDIR(st.st_mode))
    return st.st_dev, st.st_ino


def bounded(path, limit):
    st = path.lstat()
    require(stat.S_ISREG(st.st_mode) and st.st_nlink == 1 and st.st_size <= limit)
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as f:
        require(os.path.samestat(os.fstat(f.fileno()), st))
        data = f.read(limit + 1)
        last = os.fstat(f.fileno())
        require(len(data) == st.st_size and last.st_nlink == 1 and
                os.path.samestat(last, st) and os.path.samestat(last, path.lstat()) and
                last.st_size == st.st_size and last.st_mtime_ns == st.st_mtime_ns)
    return data


def sample(directory, case, role, pending=None):
    result = {}
    plans = {r + suffix for r in ROLES[:ROLES.index(role)+1] for suffix in (".json", ".plan")}
    if pending:
        plans.add(pending + ".plan")
    expected = set()
    if case[1] == "external":
        expected = {"D01.asset", "D08-back.asset"}
        if role != "seed" and case[2] == "replace":
            expected.add("orientation-1.asset")
    for path in directory.iterdir():
        name = path.name
        if name in plans:
            bounded(path, 32768)
            continue
        require(name in {DB, DB + "-wal", DB + "-shm"} | expected)
        raw = bounded(path, 4194304)
        if name in expected and raw != FIX[name[:-6]]:
            raise Mismatch()
        st = path.stat()
        result[name] = (st.st_dev, st.st_ino, len(raw), digest(raw))
    require(expected <= result.keys() and DB in result and result[DB][2] > 0)
    require((DB + "-wal" in result) == (DB + "-shm" in result))
    return result


def stable(files):
    # The shared memory lock index may change on read-only open. Never excuse main/WAL changes.
    return {k: v for k, v in files.items() if k != DB + "-shm"}


def wanted(nonce, change):
    def row(card, rev, owner, name, operation):
        key = card + str(rev)
        return dict(key=key, card=card, owner=owner, original=name, revision=rev,
                    hash=digest(FIX[name]), size=len(FIX[name]), parent="" if rev == 1 else "A1",
                    receipt=nonce + "-" + key, operation=operation,
                    state="deleted" if operation == "delete" else "live")
    answer = [row("A", 1, "P1", "D01", "seed"), row("C", 1, "P3", "D08-back", "seed")]
    if change != "seed":
        answer.append(row("A", 2, "P2" if change == "assign" else "P1",
                          "orientation-1" if change == "replace" else "D01", change))
    return answer


def decision(rows, intent):
    # Pure recovery. Never replay even when the caller did not receive an acknowledgement.
    require(intent["authorization"] == "synthetic-explicit" and intent["ocr"] == "unavailable")
    if canonical(rows) == canonical(sorted(intent["seed"], key=lambda r: r["key"])):
        return "prior-retained"
    if canonical(rows) == canonical(sorted(intent["after"], key=lambda r: r["key"])):
        return "found-unacknowledged"
    raise Mismatch()


def late_ocr(head, version, owner, original):
    return (head["state"] == "live" and head["revision"] == version and
            head["owner"] == owner and head["hash"] == original)


def bind(data, case, role, nonce, launch, pid, binding, store, files, intent):
    require(set(data) == set("trial launch role pid plan store stage changed rows tickets protection".split()))
    expected = {"seed": "seeded", "writer": case[3], "reader": "readOnly", "audit": "readOnly"}
    require((data["trial"], data["role"], data["launch"], data["stage"], data["plan"]) ==
            (case[0], role, launch, expected[role], binding))
    require(type(data["pid"]) is int and data["pid"] == pid and pid > 1)
    require(str(uuid.UUID(data["store"])) == data["store"].lower())
    require((role == "seed" and store == "") or (role != "seed" and data["store"] == store))
    require(len(data["store"]) == 36)
    require(data["changed"] is (role == "writer" and case[3] in ("metadata", "receipt")))
    require(type(data["protection"]) is dict and set(data["protection"]) == set(files))
    for value in data["protection"].values():
        level, flag = value.split("/")
        require(level in LEVELS and flag in FLAGS)
    read = role in ("reader", "audit")
    pending = role == "writer" and case[3] != "placed"
    desired = intent["after"] if pending or (read and case[4] != "seed") else intent["seed"]
    ticket_set = intent["seed"] if role == "writer" and case[3] == "metadata" else desired
    require(type(data["rows"]) is list and type(data["tickets"]) is list)
    rows = sorted(data["rows"], key=lambda r: r["key"])
    if (canonical(rows) != canonical(sorted(desired, key=lambda r: r["key"])) or
            sorted(data["tickets"]) != sorted(r["receipt"] for r in ticket_set)):
        raise Mismatch()
    if read:
        heads = {r["card"]: r for r in rows}
        live = [r for r in heads.values() if r["state"] == "live"]
        if (len(rows), len(live), sum(r["size"] for r in live)) != case[5:]:
            raise Mismatch()
        if case[4] != "seed":
            require(not late_ocr(heads["A"], 1, "P1", digest(FIX["D01"])))
        require(not late_ocr(heads["A"], 0, "P1", digest(FIX["D01"])))
        return decision(rows, intent)
    return "pending"


def exit_witness(pid, event, absent, elapsed):
    require(type(pid) is int and pid > 1 and type(event) is int and event == pid and absent is True and 0 <= elapsed < 15)


def terminate(device, pid, queue):
    require(not queue.control([], 1, 0))
    os.kill(pid, 0)  # Existence only. The sole stop command is scoped to the new guest and bundle.
    t = time.monotonic()
    q.run("xcrun", "simctl", "terminate", device, BUNDLE, timeout=10)
    events = queue.control([], 1, 4)
    require(len(events) == 1 and events[0].filter == select.KQ_FILTER_PROC and
            not (events[0].flags & select.KQ_EV_ERROR) and events[0].fflags & select.KQ_NOTE_EXIT)
    absent = False
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        absent = True
    elapsed = time.monotonic() - t
    exit_witness(pid, events[0].ident, absent, elapsed)
    return round(elapsed, 4)


def measured(name, command, *args, **options):
    # Only fixed stage names and elapsed time leave the host. No paths, arguments or tool output.
    global STEP
    prior, STEP = STEP, name
    print("Begin", name, flush=True)
    start = time.monotonic_ns()
    outcome = "incomplete"
    try:
        value = command(*args, **options)
        outcome = "ok"
        STEP = prior
        return value
    except subprocess.TimeoutExpired:
        outcome = "timeout"
        raise
    finally:
        print("End", name, outcome, (time.monotonic_ns() - start) // 1000000, "ms", flush=True)


def prepare(device, app):
    measured("boot", q.run, "xcrun", "simctl", "boot", device)
    measured("bootstatus", q.run, "xcrun", "simctl", "bootstatus", device, timeout=150)
    measured("install", q.run, "xcrun", "simctl", "install", device, str(app), timeout=180)
    docs = measured("initial-container", container, device, timeout=90)
    require(not list(docs.iterdir()))
    return docs


def container(device, timeout=10):
    value = q.run("xcrun", "simctl", "get_app_container", device, BUNDLE, "data", timeout=timeout).stdout.strip()
    path = Path(value)
    require(path.is_absolute() and device.lower() in (x.lower() for x in path.parts))
    require(path.parts[-3:-1] == ("Data", "Application") and str(uuid.UUID(path.name)) == path.name.lower())
    return path / "Documents"


def remaining(end):
    require(time.monotonic() < min(end, q.START + 1170))


def trial(device, work, docs, case, used):
    global STEP
    nonce = str(uuid.uuid4())
    directory = docs / nonce
    directory.mkdir(mode=0o700)
    roots = identity(docs), identity(directory)
    store = ""
    intent = dict(trial=case[0], nonce=nonce, layout=case[1], operation=case[2], barrier=case[3],
                  seed=wanted(nonce, "seed"), after=wanted(nonce, case[2]), expected=case[4:],
                  authorization="synthetic-explicit", ocr="unavailable")
    write_once(work / (case[0] + ".intent"), canonical(intent))
    plan = dict(trial=case[0], nonce=nonce, layout=case[1], operation=case[2], barrier=case[3],
                intent=digest(canonical(intent)), authority={n: digest(b) for n, b in FIX.items()})
    deadline = time.monotonic() + 90
    held = None
    started = time.monotonic()
    evidence = []
    try:
        for role in ROLES:
            STEP = case[0] + "-" + role + "-container"
            remaining(deadline)
            require(container(device) == docs and roots == (identity(docs), identity(directory)))
            remaining(deadline)
            STEP = case[0] + "-" + role + "-start"
            require((role == "seed" and held is None) or (role != "seed" and held and not held.closed))
            launch = str(uuid.uuid4())
            raw = canonical(dict(plan, store=store))
            write_once(directory / (role + ".plan"), raw)
            declaration = canonical([launch, digest(raw), roots, role, case])
            write_once(work / (case[0] + role), declaration)
            print(case[0], role, "predeclared", digest(declaration), "intent", plan["intent"],
                  "plan", digest(raw), flush=True)
            reply = directory / (role + ".json")

            def recheck():
                require(not os.path.lexists(reply))
                require(bounded(directory / (role + ".plan"), 32768) == raw)
                require(bounded(work / (case[0] + role), 32768) == declaration and
                        bounded(work / (case[0] + ".intent"), 32768) == canonical(intent))
                require(roots == (identity(docs), identity(directory)))
                if role == "seed":
                    require(set(directory.iterdir()) == {directory / (role + ".plan")})
                else:
                    require(stable(sample(directory, case, previous, role)) == before)

            recheck()
            with Gate(docs, roots, case[0], role, nonce, launch, digest(raw),
                      digest(declaration), min(deadline, q.START + 1170)) as gate:
                pid = gate.invoke(q.run, device, BUNDLE, used)
                STEP = case[0] + "-" + role + "-barrier"
                with closing(select.kqueue()) as queue:
                    watch = select.kevent(pid, filter=select.KQ_FILTER_PROC,
                                          flags=select.KQ_EV_ADD | select.KQ_EV_ONESHOT,
                                          fflags=select.KQ_NOTE_EXIT)
                    require(not queue.control([watch], 0, 0))
                    gate.release(queue, recheck)
                    while not reply.exists():
                        gate.live()
                        require(not queue.control([], 1, 0.01))
                    body = bounded(reply, 32768)
                    gate.replied()
                    data = json.loads(body, object_pairs_hook=unique)
                    if set(data) == {"failure", "code"}:
                        require(data["failure"] in ("platform", "contract") and re.fullmatch(r"-?\d{1,10}", data["code"]))
                        print(STEP, data["failure"], data["code"], flush=True)
                        raise Missing()
                    files = sample(directory, case, role)
                    require((DB + "-wal") in files and files[DB + "-wal"][2] > 0)
                    require(bounded(directory / (role + ".plan"), 32768) == raw)
                    result = bind(data, case, role, nonce, launch, pid, digest(raw), store, files, intent)
                    require(bounded(work / (case[0] + role), 32768) == declaration and
                            bounded(work / (case[0] + ".intent"), 32768) == canonical(intent))
                    store = data["store"]
                    observed = sorted((r["key"], r["operation"], r["owner"], r["original"],
                                       r["size"], r["state"]) for r in data["rows"])
                    print(case[0], role, "barrier", data["stage"], "process", digest(canonical([nonce, pid])),
                          "store", digest(store.encode()), "rows", canonical(observed).decode(),
                          "receipts", len(data["tickets"]), "dirty", data["changed"],
                          "files", digest(canonical(stable(files))), flush=True)
                    if role in ("reader", "audit"):
                        require(stable(files) == before)
                    STEP = case[0] + "-" + role + "-exit"
                    gate.phase_begin("exit")
                    exit_seconds = terminate(device, pid, queue)
                    gate.phase_begin("integrity")
                require(roots == (identity(docs), identity(directory)))
                after = sample(directory, case, role)
                require(stable(after) == stable(files) and bounded(reply, 32768) == body)
                if role == "seed":
                    pin = directory / ("D01.asset" if case[1] == "external" else DB)
                    held = pin.open("rb")
                    pinned = (os.fstat(held.fileno()).st_dev, os.fstat(held.fileno()).st_ino)
                require(pinned == (pin.stat().st_dev, pin.stat().st_ino))
                if case[1] == "external":
                    held.seek(0)
                    require(held.read(100000) == FIX["D01"])
                if role == "writer":
                    require(after[DB][:2] == before[DB][:2])
                before = stable(after)
                previous = role
                proof = digest(canonical([body.hex(), after, pid, result]))
                gate.finish(proof)
                evidence.append(proof)
                print(case[0], role, data["stage"], "exit-observed", exit_seconds, result, "binding", proof,
                      "bytes", sum(v[2] for v in files.values()), "protection", canonical(data["protection"]).decode(),
                      flush=True)
        remaining(deadline)
        require(len(evidence) == len(set(evidence)) == 4)
        print(case[0], "observed", case[4], *case[5:], "seconds", round(time.monotonic() - started, 2),
              flush=True)
    finally:
        if held:
            held.close()


def compile_swift(*args, timeout):
    result = q.run(*args, timeout=timeout, check=False)
    if result.returncode:
        output = result.stderr + "\n" + result.stdout
        for source, line, col in re.findall(r"/(Reader|Probe|Writer|Observer|Launch)\.swift:(\d{1,5}):(\d{1,4}): error:",
                                            output)[:5]:
            print("compiler location", source, line, col)
        q.diagnostic(output)
        raise q.BuildFailure("Swift command failed")


def compile_probes(work):
    global STEP
    sdk = q.run("xcrun", "--sdk", "iphonesimulator", "--show-sdk-path").stdout.strip()
    require(Path(sdk).is_absolute() and Path(sdk).is_dir())
    flags = ["xcrun", "--sdk", "iphonesimulator", "swiftc", "-target", "arm64-apple-ios17.0-simulator",
             "-sdk", sdk, "-swift-version", "6", "-strict-concurrency=complete", "-parse-as-library"]
    STEP = "observer-typecheck"
    compile_swift(*flags, "-typecheck", str(SOURCE / "Observer.swift"), timeout=90)
    print("Observer SDK surface only. No link, prompt, access or Contacts trial.", flush=True)
    STEP = "compile"
    app = work / "Restart.app"
    app.mkdir()
    for name in ASSETS:
        write_once(app / (name + ".bin"), FIX[name])
    binary = app / "Restart"
    compile_swift(*flags, "-module-name", "Restart",
          *(str(SOURCE / (name + ".swift")) for name in ("Launch", "Probe", "Writer", "Reader")),
          "-o", str(binary), timeout=150)
    STEP = "binary-check"
    info = dict(CFBundleExecutable="Restart", CFBundleIdentifier=BUNDLE, CFBundleName="Restart",
                CFBundlePackageType="APPL", CFBundleVersion="1", CFBundleShortVersionString="1.0",
                CFBundleInfoDictionaryVersion="6.0", MinimumOSVersion="17.0", UIDeviceFamily=[1],
                DTPlatformName="iphonesimulator", CFBundleSupportedPlatforms=["iPhoneSimulator"],
                UILaunchScreen={}, LSRequiresIPhoneOS=True,
                UIApplicationSceneManifest={"UIApplicationSupportsMultipleScenes": False})
    write_once(app / "Info.plist", plistlib.dumps(info))
    libs = q.run("xcrun", "otool", "-L", str(binary)).stdout
    commands = q.run("xcrun", "otool", "-l", str(binary)).stdout
    require("Contacts" not in libs and "CoreData" in libs and "LC_BUILD_VERSION" in commands)
    # Inspection only. No identity, credential, codesign write, signing step or install fallback.
    if "LC_CODE_SIGNATURE" in commands:
        meta = q.run("/usr/bin/codesign", "-d", "--verbose=4", str(binary))
        detail = meta.stdout + meta.stderr
        require("Signature=adhoc" in detail and "TeamIdentifier=not set" in detail and
                "Authority=" not in detail and "linker-signed" in detail)
        print("Simulator linker metadata only", flush=True)
    else:
        print("No signature load command", flush=True)
    require(sum(x.stat().st_size for x in app.iterdir()) <= 16000000)
    print("Disposable simulator probe", digest(bounded(binary, 16000000)), flush=True)
    return app


def main():
    global STEP
    require(sys.platform == "darwin" and os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted" and
            os.environ.get("GITHUB_ACTIONS") == "true" and os.environ.get("GITHUB_RUN_ATTEMPT") == "1"
            and sys.version_info >= (3, 10) and Path.cwd() == ROOT)
    os.umask(0o077)
    sdk = q.inventory(restart26=True)
    with TemporaryDirectory(dir=os.environ["RUNNER_TEMP"]) as dest:
        work = Path(dest)
        app = compile_probes(work)
        STEP = "guest"
        with q.fresh_simulator(sdk) as (device, _):
            pending = None
            try:
                STEP = "initial-documents"
                docs = prepare(device, app)
                used = set()
                for case in MATRIX:
                    trial(device, work, docs, case, used)
                require(len(used) == 44)
            except Exception as failure:
                print("Interrupted", STEP, flush=True)
                print("Primary", STEP, failure_kind(failure), flush=True)
                pending = STEP, failure
            finally:
                try:
                    measured("shutdown", q.run, "xcrun", "simctl", "shutdown", device, timeout=60)
                    print("Guest shut down", flush=True)
                except Exception as failure:
                    print("Cleanup", STEP, failure_kind(failure), flush=True)
                    if pending is None:
                        pending = STEP, failure
                # Attribute a failure leaving the guest context to deletion, even after an earlier fault.
                STEP = "guest-delete"
        if pending is not None:
            STEP, problem = pending
            raise problem
    print("Disposable storage experiment complete. 11 rows. No full-case credit.")


def failure_kind(exc):
    kind = "incomplete"
    if isinstance(exc, q.BuildFailure):
        kind = "compiler"
    elif isinstance(exc, (q.Capability, PermissionError)):
        kind = "platform"
    elif isinstance(exc, Mismatch):
        kind = "state-mismatch"
    elif isinstance(exc, subprocess.TimeoutExpired):
        kind = "timeout"
    elif isinstance(exc, (Missing, Invalid)):
        kind = "evidence"
    return kind


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        print("HOLD", STEP, failure_kind(exc), flush=True)
        sys.exit(1)
