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
from tempfile import TemporaryDirectory

from evidence import ReviewRequired, check_evidence, check_tests, require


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


def run(*args, timeout=90, check=True):
    # Direct tool output, including stderr, must stay inside the disposable job.
    result = subprocess.run(args, capture_output=True, text=True, errors="replace", timeout=timeout)
    if check and result.returncode:
        diagnostic(result.stdout + "\n" + result.stderr)
        raise ReviewRequired(f"{args[0]} exited {result.returncode}")
    return result


def diagnostic(output):
    # Classify the first failure without exposing compiler text, local paths or device IDs.
    match = re.search(r"(?:^|/)(RouteAProbe|QualificationTests|EmptyHost)\.swift:(\d+):(\d+): error:", output, re.M)
    if match:
        print(f"Source {match[1]}.swift line={match[2]} column={match[3]}")
    for phrase in ("cannot find", "has no member", "ambiguous use", "cannot convert",
                   "main actor-isolated", "non-sendable", "does not conform", "unavailable",
                   "unable to find a destination", "failed to boot", "failed to install",
                   "code signing", "timed out", "failed to load", "build failed", "test failed"):
        if phrase in output.lower():
            print("Diagnostic category:", phrase)
            break


def inventory():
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
    require(result.returncode == 0 and len(found) == len(patterns),
            "Incomplete host inventory or first-launch setup required")
    require(int(found["Swift"].split(".")[0]) >= 6 and int(found["SDK"].split(".")[0]) >= 18,
            "Incompatible Swift or iOS SDK")
    return found["SDK"]


def select_runtime(sdk):
    runtimes = json.loads(run("xcrun", "simctl", "list", "-j", "runtimes").stdout)["runtimes"]
    devices = json.loads(run("xcrun", "simctl", "list", "-j", "devices", "available").stdout)["devices"]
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
        if not available or numbers[0] < 17 or numbers[:2] > tuple(map(int, sdk.split(".")[:2])):
            continue
        for device in devices.get(runtime["identifier"], []):
            model = device.get("deviceTypeIdentifier", "")
            if re.fullmatch(r"com\.apple\.CoreSimulator\.SimDeviceType\.iPhone-[0-9A-Za-z-]+", model):
                candidates.append((numbers, model, runtime["identifier"], version))
    require(candidates, "No supported installed iPhone simulator runtime and device type")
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


def run_smoke(root, command, device, version):
    result_path = root / "Smoke.xcresult"
    attachments = root / "attachments"
    result = run(*command, "-parallel-testing-enabled", "NO", "-resultBundlePath", result_path,
                 "test-without-building", timeout=480, check=False)
    print("Smoke test-without-building exit", result.returncode)
    console = result.stdout + "\n" + result.stderr
    if result.returncode:
        diagnostic(console)
    require(result_path.is_dir(), "Missing test result bundle")
    tool = ["xcrun", "xcresulttool"]
    report = json.loads(run(*tool, "get", "test-results", "tests", "--path", result_path).stdout)
    summary = json.loads(run(*tool, "get", "test-results", "summary", "--path", result_path).stdout)
    complete = attempt("XCTest inventory", check_tests, report, summary, device, version)
    run(*tool, "export", "attachments", "--path", result_path, "--output-path", attachments)
    if "B14 D01 bytes=" not in console:
        console = run(*tool, "get", "log", "--type", "console", "--path", result_path).stdout
    fixtures = {p.stem: (p.stat().st_size, sha256(p.read_bytes()).hexdigest())
                for p in Path("next_native").glob("*.bin")}
    check_evidence(console, attachments, fixtures)
    require(complete and result.returncode == 0, "Smoke tests require review")


def attempt(stage, operation, *args):
    print("Starting", stage, flush=True)
    try:
        operation(*args)
        return True
    except ReviewRequired as error:
        print(stage, "requires review:", error)
    except (OSError, ValueError, LookupError, TypeError, subprocess.TimeoutExpired, plistlib.InvalidFileException) as error:
        print(stage, "could not be verified:", type(error).__name__)
    return False


def qualify():
    require(sys.platform == "darwin" and os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted"
            and os.environ.get("GITHUB_ACTIONS") == "true", "Disposable hosted Mac required")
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
            require(route_ok and smoke_ok, "Incomplete simulator qualification")
        finally:
            os.chdir(ROOT)


def smoke(root, device, version):
    command = build(root, "Smoke", device)
    run("xcrun", "simctl", "bootstatus", device, "-b", timeout=180)
    try:
        run_smoke(root, command, device, version)
    finally:
        run("xcrun", "simctl", "shutdown", device)


if __name__ == "__main__":
    os.umask(0o077)
    sys.exit(0 if attempt("Simulator qualification", qualify) else 1)
