"""Unsigned simulator-only qualification on an ephemeral GitHub-hosted Mac."""

from contextlib import contextmanager
from hashlib import sha256
import json
import os
from pathlib import Path
import plistlib
import re
import shutil
import subprocess
import sys
import time
import streams
from tempfile import TemporaryDirectory

from evidence import (BehaviorMismatch, BuildFailure, Capability, Incomplete, ReviewRequired,
                      check_evidence, check_tests, describe_export, no_duplicates,
                      METHODS, require)


ROOT = Path(__file__).resolve().parent.parent
PROJECT = "BCSLTrials.xcodeproj"
PURPOSES = {
    "RouteA": "Open the new-contact editor for one fictional contact you review.",
    "SmokeHost": "Test fictional vCard serialization. No contact lookup is required.",
}
BUILD_OPTIONS = [
    "-project", PROJECT, "-sdk", "iphonesimulator", "-configuration", "Debug",
    "-disableAutomaticPackageResolution", "CODE_SIGNING_ALLOWED=NO",
    "CODE_SIGNING_REQUIRED=NO", "CODE_SIGN_IDENTITY=", "DEVELOPMENT_TEAM=",
]


# Reserve time for teardown. GitHub enforces the independent 25-minute job limit.
START = time.monotonic()


def run(*args, timeout=90, check=True):
    cleanup = args[:3] in (("xcrun","simctl","shutdown"),("xcrun","simctl","delete"))
    remaining = (1410 if cleanup else 1320) - (time.monotonic()-START)
    if remaining < 1:
        raise Incomplete("Stage time budget exhausted")
    timeout = min(timeout,remaining)
    # Direct tool output, including stderr, must stay inside the disposable job.
    result = subprocess.run(args, capture_output=True, text=True, errors="replace", timeout=timeout)
    if check and result.returncode:
        output = result.stdout + "\n" + result.stderr
        diagnostic(output)
        if "simctl" in args or any(key in output.lower() for key in
                ("unable to find a destination","sdk cannot be located","runtime is not available",
                 "requires a development team","signing requires","failed to boot","failed to install")):
            raise Capability("Requested simulator or SDK unavailable")
        if (args[0]=="xcodebuild" and args[-1] in ("build","build-for-testing")) or "swiftc" in args:
            if re.search(r"(?:\.swift:\d+:\d+: error:|SwiftCompile.*failed|linker command failed)",output):
                raise BuildFailure("Compiler or linker rejected input")
            raise Incomplete("Build command failed without an attributed compiler diagnostic")
        raise ReviewRequired(f"{args[0]} exited {result.returncode}")
    return result


def diagnostic(output):
    # Classify the first failure without exposing compiler text, local paths or device IDs.
    match = re.search(r"(?:^|/)(RouteAProbe|QualificationTests|EmptyHost|ObserverAPI)\.swift:(\d+):(\d+): error:", output, re.M)
    if match:
        print(f"Source {match[1]}.swift line={match[2]} column={match[3]}")
    for phrase in ("cannot find", "has no member", "ambiguous use", "cannot convert",
                   "main actor-isolated", "non-sendable", "does not conform", "unavailable",
                   "unable to find a destination", "failed to boot", "failed to install",
                   "code signing", "timed out", "failed to load", "build failed", "test failed"):
        if phrase in output.lower():
            print("Diagnostic category:", phrase)
            break


def inventory(*, restart26=False):
    result = run("/bin/sh", "next_native/inventory.sh", check=False)
    lines = result.stdout.splitlines()
    patterns = {
        "macOS": r"ProductVersion:\s*([0-9.]+)",
        "macOS build": r"BuildVersion:\s*([0-9A-Za-z]+)",
        "architecture": r"(arm64)",
        "Xcode": r"Xcode ([0-9.]+)",
        "Xcode build": r"Build version ([0-9A-Za-z]+)",
        "Swift": r"(?:swift-driver version: [0-9.]+ )?Apple Swift version ([0-9.]+)(?: .*)?",
        "SDK": r"iOS Simulator SDK version ([0-9.]+)",
        "SDK build": r"iOS Simulator SDK build ([0-9A-Za-z]+)",
    }
    found = {}
    for key, pattern in patterns.items():
        values = [m[1] for line in lines if (m := re.fullmatch(pattern, line))]
        if len(values) == 1:
            found[key] = values[0]
            print(f"{key} {values[0]}")
    if result.returncode:
        raise Capability("Host inventory or first-launch requirement")
    require(len(found)==len(patterns),"Incomplete host inventory")
    if restart26:
        # The isolated restart branch has exactly one toolchain. No fallback to the Smoke lane.
        pins = {"architecture": "arm64", "Xcode": "26.6", "Xcode build": "17F113",
                "Swift": "6.3.3", "SDK": "26.5", "SDK build": "23F81a"}
        if (not re.fullmatch(r"26\.\d+(?:\.\d+)?", found["macOS"])
                or any(found[key] != value for key, value in pins.items())):
            raise Capability("Unexpected iOS 26 host or developer tools")
        return found["SDK"]
    if (int(found["Swift"].split(".")[0]) < 6 or int(found["Xcode"].split(".")[0]) != 27
            or int(found["SDK"].split(".")[0]) != 27):
        raise Capability("Expected Xcode 27, Swift 6 and iOS 27 SDK")
    return found["SDK"]


def select_runtime(sdk):
    runtimes = json.loads(run("xcrun", "simctl", "list", "-j", "runtimes").stdout)["runtimes"]
    devices = json.loads(run("xcrun", "simctl", "list", "-j", "devices", "available").stdout)["devices"]
    if sdk == "26.5":
        target = "com.apple.CoreSimulator.SimRuntime.iOS-26-5"
        model = "com.apple.CoreSimulator.SimDeviceType.iPhone-17-Pro"
        matches = [r for r in runtimes if r["identifier"] == target]
        if (len(matches) != 1 or matches[0]["version"] != sdk
                or matches[0]["buildversion"] != "23F77"
                or matches[0]["isAvailable"] is not True or matches[0].get("availabilityError")
                or not any(d.get("deviceTypeIdentifier") == model and d.get("isAvailable") is True
                           and not d.get("availabilityError") for d in devices.get(target, []))):
            raise Capability("Pinned iOS 26 simulator runtime or model unavailable")
        # Only the type is reused. The guest itself must come from a new create operation.
        print("Selected iOS 26.5 build 23F77 iPhone-17-Pro", flush=True)
        return model, target, sdk
    candidates = []
    for runtime in runtimes:
        if not re.fullmatch(r"com\.apple\.CoreSimulator\.SimRuntime\.iOS-[0-9-]+", runtime["identifier"]):
            continue
        version, build = runtime["version"], runtime["buildversion"]
        require(re.fullmatch(r"\d+\.\d+(?:\.\d+)?", version) and re.fullmatch("[A-Za-z0-9]+", build),
                "Unrecognized runtime metadata")
        available = runtime["isAvailable"] is True
        print(f"Runtime iOS {version} build {build} available={available}")
        numbers = tuple(map(int, version.split(".")))
        if not available or numbers[0] != 27 or numbers[:2] > tuple(map(int, sdk.split(".")[:2])):
            continue
        for device in devices.get(runtime["identifier"], []):
            model = device.get("deviceTypeIdentifier", "")
            if re.fullmatch(r"com\.apple\.CoreSimulator\.SimDeviceType\.iPhone-[0-9A-Za-z-]+", model):
                candidates.append((numbers, model, runtime["identifier"], version))
    if not candidates:
        raise Capability("No compatible installed iPhone runtime")
    _, model, runtime_id, version = max(candidates)
    print("Selected iOS", version, model.split(".")[-1])
    return model, runtime_id, version


@contextmanager
def fresh_simulator(sdk):
    model, runtime, version = select_runtime(sdk)
    device = run("xcrun", "simctl", "create", "BCSL-Qualification", model, runtime).stdout.strip()
    require(re.fullmatch(r"[0-9A-Fa-f]{8}(?:-[0-9A-Fa-f]{4}){3}-[0-9A-Fa-f]{12}", device),
            "Failed to identify new simulator")
    try:
        yield device, version
    finally:
        # This identifier comes exclusively from the successful create command above.
        run("xcrun", "simctl", "delete", device)
        print("Disposed of the new simulator")


def verify_settings(target):
    output = run("xcodebuild", *BUILD_OPTIONS, "-target", target, "-showBuildSettings", "-json")
    rows = json.loads(output.stdout)
    require(len(rows) == 1 and rows[0]["target"] == target, "Unexpected settings target")
    settings = rows[0]["buildSettings"]
    required = {
        "CONFIGURATION": "Debug", "PLATFORM_NAME": "iphonesimulator",
        "SUPPORTED_PLATFORMS": "iphonesimulator", "SWIFT_VERSION": "6.0",
        "SWIFT_STRICT_CONCURRENCY": "complete", "SWIFT_DEFAULT_ACTOR_ISOLATION": "nonisolated",
        "IPHONEOS_DEPLOYMENT_TARGET": "17.0", "CODE_SIGNING_ALLOWED": "NO",
        "CODE_SIGNING_REQUIRED": "NO", "PRODUCT_BUNDLE_IDENTIFIER": "org.example.bcsl0b." + target.lower(),
    }
    for key, value in required.items():
        require(settings.get(key) == value, "Unexpected setting " + key)
    for key in ("DEVELOPMENT_TEAM", "CODE_SIGN_IDENTITY", "CODE_SIGN_ENTITLEMENTS", "PROVISIONING_PROFILE_SPECIFIER"):
        require(not settings.get(key), "Unexpected signing input " + key)
    print(target, "settings verified", json.dumps(required, sort_keys=True))


def verify_product(bundle, target):
    info = plistlib.loads((bundle / "Info.plist").read_bytes())
    require(info["CFBundleIdentifier"] == "org.example.bcsl0b." + target.lower()
            and info["CFBundleExecutable"] == target and info["DTPlatformName"] == "iphonesimulator"
            and info["CFBundleSupportedPlatforms"] == ["iPhoneSimulator"]
            and info["MinimumOSVersion"] == "17.0", "Unexpected built bundle or platform")
    usage = {k: v for k, v in info.items() if "UsageDescription" in k}
    expected = {"NSContactsUsageDescription": PURPOSES[target]} if target in PURPOSES else {}
    require(usage == expected and not (bundle / "embedded.mobileprovision").exists(),
            "Unexpected built privacy or provisioning configuration")
    print(target, "verified Info.plist", info["CFBundleIdentifier"], "purpose keys", sorted(usage))
    for binary in [bundle / target, *sorted(bundle.glob("*.dylib"))]:
        build = run("xcrun", "vtool", "-show-build", binary).stdout
        require(re.search(r"platform\s+IOSSIMULATOR\b", build, re.I), "Unexpected executable platform")
        require(binary.name in (target, target + ".debug.dylib", "__preview.dylib"),
                "Unrecognized dynamic library")
        print(target, binary.name, "SHA256", sha256(binary.read_bytes()).hexdigest())


def build(root, scheme, device):
    is_smoke = scheme == "Smoke"
    targets = ["SmokeHost", "QualificationTests"] if is_smoke else ["RouteA"]
    for target in targets:
        verify_settings(target)
    derived = root / scheme
    command = ["xcodebuild", *BUILD_OPTIONS, "-scheme", scheme, "-derivedDataPath", derived,
               "-destination", "platform=iOS Simulator,id=" + device]
    action = "build-for-testing" if is_smoke else "build"
    print(scheme, action)
    run(*command, action, timeout=360)
    products = derived / "Build/Products/Debug-iphonesimulator"
    app = products / (targets[0] + ".app")
    verify_product(app, targets[0])
    if is_smoke:
        tests = app / "PlugIns/QualificationTests.xctest"
        verify_product(tests, "QualificationTests")
        for fixture in Path("next_native").glob("*.bin"):
            require((tests / fixture.name).read_bytes() == fixture.read_bytes(), "Changed bundled resource")
    print(scheme, "product checks complete")
    return command


def remaining(maximum):
    left = 1320 - (time.monotonic()-START)
    if left < 1:
        raise streams.Refusal("time-budget")
    return min(left, maximum)


def run_smoke(root, command, device, version):
    result_path = root / "Smoke.xcresult"
    attachments = root / "attachments"
    args = (*command, "-parallel-testing-enabled", "NO", "-resultBundlePath", result_path,
            "test-without-building")
    try:
        result = streams.capture(args, remaining(480), 8*1024*1024)
        print("Smoke test-without-building exit", result.returncode)
    except (streams.Refusal, OSError) as exc:
        print("Test output INSTRUMENT_FAILURE", str(exc) if isinstance(exc, streams.Refusal) else "spawn")
        result = subprocess.CompletedProcess(args, -1, b"", b"")
    console = (result.stdout + b"\n" + result.stderr).decode("utf-8",errors="replace")
    if result.returncode:
        diagnostic(console)
    if not result_path.is_dir():
        if any(k in console.lower() for k in ("failed to boot","failed to install","runtime is not available")):
            raise Capability("Simulator unavailable")
        raise Incomplete("Missing test result bundle")
    tool = ["xcrun", "xcresulttool"]
    times = {}
    def inventory_result():
        report = json.loads(run(*tool,"get","test-results","tests","--path",result_path).stdout,
                            object_pairs_hook=no_duplicates)
        summary = json.loads(run(*tool,"get","test-results","summary","--path",result_path).stdout,
                             object_pairs_hook=no_duplicates)
        check_tests(report,summary,device,version,observed=times)

    tokens = {}
    def check_console():
        # The inventory and transcript have a combined 90s cap inside the driver budget.
        stop = time.monotonic()+90
        def invoke(*args):
            left = stop-time.monotonic()
            if left < 1:
                raise streams.Refusal("time-budget")
            return streams.capture((*tool,*args), remaining(min(left,60)))
        try:
            tokens.update(streams.collect(result, result_path, root/"diagnostics",
                                          device, METHODS, invoke))
        except streams.Refusal:
            raise ReviewRequired("Console coverage incomplete") from None

    inventory_ok = attempt("XCTest inventory",inventory_result)
    console_ok = attempt("Console attribution",check_console)
    eligible = inventory_ok and console_ok and result.returncode==0

    def exported():
        run(*tool,"export","attachments","--path",result_path,"--output-path",attachments)
        if not times:
            describe_export(attachments,device)
            raise Incomplete("No reliable six-method execution inventory")
        fixtures={p.stem:(p.stat().st_size,sha256(p.read_bytes()).hexdigest())
                  for p in Path("next_native").glob("*.bin")}
        check_evidence(attachments,fixtures,times,device,credit=eligible,tokens=tokens)

    receipts_ok = attempt("Attachment audit",exported)
    if not (eligible and receipts_ok):
        raise Incomplete("Smoke incomplete, retain the component findings above")
    print("PROBE_SUCCESS six XCTest results and attributed receipts. B cases remain open.")


def attempt(stage, operation, *args):
    print("Starting",stage,flush=True)
    try:
        operation(*args)
        return True
    except BuildFailure as error:
        print(stage,"COMPILE_FAILURE",error)
    except Capability as error:
        print(stage,"PLATFORM_INCOMPATIBLE",error)
    except BehaviorMismatch as error:
        print(stage,"BEHAVIOR_FAILURE",error)
    except Incomplete as error:
        print(stage,"INSUFFICIENT_EVIDENCE",error)
    except ReviewRequired as error:
        print(stage,"INSTRUMENT_FAILURE",error)
    except (FileNotFoundError,subprocess.TimeoutExpired) as error:
        print(stage,"INSUFFICIENT_EVIDENCE",type(error).__name__)
    except (AttributeError,RecursionError,OverflowError,OSError,ValueError,LookupError,TypeError,
            subprocess.SubprocessError,plistlib.InvalidFileException) as error:
        print(stage,"INSTRUMENT_FAILURE",type(error).__name__)
    except Exception:
        # The job fails closed. Never expose exception details or a traceback in a public log.
        print(stage,"INSTRUMENT_FAILURE unexpected reader error")
    return False


def observer_surface():
    # This is a separate type-check, with no executable, store access, prompt or app linkage.
    sdk=run("xcrun","--sdk","iphonesimulator","--show-sdk-path").stdout.strip()
    require(sdk.startswith("/") and "\n" not in sdk and Path(sdk).is_dir(),"Bad simulator SDK path")
    run("xcrun","--sdk","iphonesimulator","swiftc","-typecheck","-sdk",sdk,"-target",
        "arm64-apple-ios17.0-simulator","-swift-version","6","-strict-concurrency=complete",
        "next_native/ObserverAPI.swift",timeout=90)
    print("Observer API type-check only passed. Contacts access and trials NOT RUN.")


def qualify():
    require(sys.platform == "darwin" and os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted"
            and os.environ.get("GITHUB_ACTIONS") == "true", "Disposable hosted Mac required")
    if sys.version_info < (3,10):
        raise Capability("Python 3.10 or later required")
    sdk = inventory()
    with TemporaryDirectory(dir=os.environ["RUNNER_TEMP"]) as directory, fresh_simulator(sdk) as destination:
        root = Path(directory)
        device, version = destination
        # Xcode can create workspace state when opening the project. Keep it off the checkout.
        for name in (PROJECT, "next_native"):
            shutil.copytree(ROOT / name, root / name)
        os.chdir(root)
        try:
            route_ok = attempt("RouteA build only", build, root, "RouteA", device)
            print("Manual editor trials A01-A05 NOT RUN. Independent observation required.")
            smoke_ok = attempt("Smoke", smoke, root, device, version)
            api_ok = attempt("Observer API type-check",observer_surface)
            if not (route_ok and smoke_ok and api_ok):
                raise Incomplete("Incomplete simulator qualification")
            print("All required simulator stages returned successfully. Cleanup pending.")
        finally:
            os.chdir(ROOT)


def smoke(root, device, version):
    command = build(root, "Smoke", device)
    run("xcrun", "simctl", "bootstatus", device, "-b", timeout=180)
    try:
        run_smoke(root, command, device, version)
    finally:
        run("xcrun", "simctl", "shutdown", device, timeout=40)


if __name__ == "__main__":
    os.umask(0o077)
    sys.exit(0 if attempt("Simulator qualification", qualify) else 1)
