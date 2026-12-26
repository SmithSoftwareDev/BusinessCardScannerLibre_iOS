#!/bin/sh
# B01 only. Read host and installed tool versions. Never install, boot or select anything.
set -eu
stop_inventory() { printf '%s\n' "BLOCKED. $1"; exit 3; }
[ "$(/usr/bin/uname -s)" = Darwin ] || stop_inventory 'A Mac is required.'
/usr/bin/sw_vers
/usr/bin/uname -m
for tool in /usr/bin/xcode-select /usr/bin/xcodebuild /usr/bin/xcrun; do
    [ -x "$tool" ] || stop_inventory 'Developer tools are unavailable.'
done
developer=$(/usr/bin/xcode-select --print-path 2>/dev/null) || stop_inventory 'No active developer directory.'
[ -x "$developer/usr/bin/xcodebuild" ] || stop_inventory 'No active full Xcode application.'
/usr/bin/xcodebuild -version 2>/dev/null || stop_inventory 'Xcode version unavailable.'
/usr/bin/xcodebuild -checkFirstLaunchStatus >/dev/null 2>&1 || stop_inventory 'Xcode first-launch readiness is unconfirmed. Do not run setup.'
/usr/bin/xcodebuild -showsdks 2>/dev/null || stop_inventory 'SDK list unavailable.'
/usr/bin/xcrun swift --version 2>/dev/null || stop_inventory 'Swift unavailable.'
/usr/bin/xcrun simctl list runtimes 2>/dev/null || stop_inventory 'Simulator runtime list unavailable.'
version=$(/usr/bin/xcrun --sdk iphonesimulator --show-sdk-version 2>/dev/null) || stop_inventory 'iOS Simulator SDK unavailable.'
printf 'iOS Simulator SDK version %s\n' "$version"
build=$(/usr/bin/xcrun --sdk iphonesimulator --show-sdk-build-version 2>/dev/null) || build=$(/usr/bin/xcodebuild -version -sdk iphonesimulator ProductBuildVersion 2>/dev/null) || stop_inventory 'Simulator SDK build unavailable.'
[ -n "$build" ] && [ -n "$version" ] || stop_inventory 'Simulator SDK identity incomplete.'
printf 'iOS Simulator SDK build %s\n' "$build"
printf '%s\n' 'B01 host inventory only. Confirm an available iOS runtime, isolated destination and built settings separately.'
