"""Secondary observations after a strict PNG refusal. No display or acceptance verdict."""
from hashlib import sha256
import re
import struct
from time import monotonic
import zlib

import raster


W, H = 1050, 600
REFUSAL = "pre-IDAT/eXIf/small/c4/unsupported-metadata"
# Matches only the closed categories emitted by the original ImageIO reader.
APPLE = (r"unavailable|(?:match|other)\.(?:absent|same|other)\."
         r"(?:(?:absent|one|other)\.){3}(?:absent|match|other)\."
         r"(?:absent|square|other)\.(?:plain|exif|tiff|both)\.(?:extra|clear)")


def binding(label, png, frame, properties):
    body = "|".join(("PNG8", "testVisionCleanD01Smoke", label, png, frame, properties))
    return sha256(body.encode("ascii")).hexdigest()


def apple_state(properties):
    if properties == "unavailable":
        return "unavailable"
    if not re.fullmatch(APPLE, properties):
        return "malformed"
    geometry, profile, top, orient, color, dims, spacing, scope, extra = properties.split(".")
    if "other" in (geometry, profile, top, orient, color, dims, spacing):
        return "conflict"
    if (scope in ("plain", "tiff") and (color != "absent" or dims != "absent") or
            scope in ("plain", "exif") and (orient != "absent" or spacing != "absent")):
        return "contradiction"
    if profile == "absent" or extra != "clear":
        return "incomplete"
    return "observed"


class Stop(Exception):
    """Only literal categories. Never relay an input or library exception."""


def need(ok, code):
    if not ok:
        raise Stop(code)


def tiff(data, out):
    need(17 <= len(data) <= 1024, "size")
    fmt = {b"II*\0": "<", b"MM\0*": ">"}.get(data[:4])
    need(fmt is not None, "header")
    out["order"] = "little" if fmt == "<" else "big"
    used = set(range(8))
    visited = set()
    density = {}

    def read(layout, offset):
        need(0 <= offset <= len(data) - struct.calcsize(fmt + layout), "bounds")
        return struct.unpack_from(fmt + layout, data, offset)

    def claim(pos, size):
        need(pos >= 8 and pos % 2 == 0 and 0 < size <= len(data) - pos, "range")
        span = range(pos, pos + size)
        need(used.isdisjoint(span), "overlap")
        used.update(span)

    def directory(start, nested):
        need(start not in visited, "cycle")
        visited.add(start)
        n, = read("H", start)
        need(1 <= n <= 32, "count")
        claim(start, 6 + 12*n)
        out["child" if nested else "root"] = n
        link, = read("I", start + 2 + 12*n)
        need(link not in visited, "cycle")
        need(link == 0, "next-ifd")
        last, sub = -1, None
        axes = set()
        for index in range(n):
            pos = start + 2 + 12*index
            tag, kind, count = read("HHI", pos)
            need(tag > last, "duplicate-or-order")
            last = tag
            if tag in (0x8825, 0x927c, 0x9286, 0x010e, 0x010f, 0x0110, 0x0131,
                       0x0132, 0x013b, 0x9003, 0x9004, 0xa420, 0xa431, 0xa435):
                raise Stop("private")
            if tag in (0x014a, 0xa005, 0x0201, 0x0202, 0x0111, 0x0117, 0x0144, 0x0145):
                raise Stop("auxiliary")
            if tag in (0x8773, 0x013e, 0x013f, 0x012d, 0x0106, 0x0211, 0x0214, 0xa500):
                raise Stop("alternate-color")
            if tag in (0x0102, 0x0115, 0x0152, 0x0153, 0x9101, 0x9102):
                raise Stop("alternate-samples")
            if tag == 0x9000 and nested:
                need(kind == 7 and count == 4, "version-shape")
                need(data[pos+8:pos+12] in (b"0220", b"0221", b"0230", b"0231",
                                          b"0232", b"0300"), "version-unknown")
                out["version"] = "known"
                continue
            if tag in (0x011a, 0x011b) and not nested:
                need(kind == 5 and count == 1, "density-type")
                ptr, = read("I", pos+8)
                claim(ptr, 8)
                num, den = read("II", ptr)
                need(num > 0 and den > 0, "density-value")
                density[tag] = (num, den)
                continue
            need(count == 1 and kind in (3, 4), "type-or-count")
            if kind == 3:
                need(data[pos+10:pos+12] == b"\0\0", "padding")
            value, = read("H" if kind == 3 else "I", pos+8)
            if tag == 0x8769:
                need(not nested and kind == 4 and value >= 8, "sub-ifd")
                sub = value
            elif tag == 0x0112 and not nested:
                need(kind == 3 and 1 <= value <= 8, "orientation-value")
                out["angle"] = "identity" if value == 1 else "transform"
                need(value == 1, "transform")
            elif tag == 0xa001 and nested:
                need(kind == 3, "color-type")
                out["color"] = "srgb" if value == 1 else "other"
                need(value == 1, "color")
            elif tag in ((0xa002, 0xa003) if nested else (0x0100, 0x0101)):
                need(value == (W if tag in (0x0100, 0xa002) else H), "dimensions")
                axes.add(tag)
            elif tag == 0x0128 and not nested:
                need(kind == 3 and value in (1, 2, 3), "unit")
                density[tag] = value
            else:
                raise Stop("unknown-field")
        need(len(axes) in (0, 2), "partial-dimensions")
        if axes:
            out["exsize" if nested else "size"] = "match"
        if sub is not None:
            directory(sub, True)

    directory(read("I", 4)[0], False)
    need(len(used) == len(data), "unclaimed")
    if not density:
        return None
    need(len(density) == 3, "partial-density")
    (x, u), (y, v), unit = (density[k] for k in (0x011a, 0x011b, 0x0128))
    need(x*v == y*u, "asymmetric")
    out["spacing"] = {1: "ratio", 2: "inch", 3: "cm"}[unit]
    return x, u, unit


def spacing(exif, physical):
    if exif is None or physical is None:
        return "unpaired"
    x, den, unit = exif
    ppm, _, metric = physical
    if unit == 1 or not metric:
        return "ratio-only"
    # At most half a rounded pixel per metre. Use exact rational arithmetic.
    a, b = (x*5000, den*127) if unit == 2 else (x*100, den)
    return "consistent" if 2*abs(a-ppm*b) <= b else "conflict"


def unpack_png(data):
    need(type(data) is bytes and 0 < len(data) <= 4194304, "size")
    need(data[:8] == b"\x89PNG\r\n\x1a\n", "signature")
    pos, count, ended = 8, 0, False
    parts, metadata, profile = [], [], None
    while pos < len(data):
        count += 1
        need(not ended and count <= 1056 and pos+12 <= len(data), "framing")
        size, key = struct.unpack_from(">I4s", data, pos)
        end = pos + size + 8
        need(end+4 <= len(data), "chunk-length")
        need(zlib.crc32(data[pos+4:end]) == struct.unpack_from(">I", data, end)[0], "crc")
        value = data[pos+8:end]
        if count == 1:
            need(key == b"IHDR" and value == struct.pack(">IIBBBBB", W, H, 8, 6, 0, 0, 0), "ihdr")
        elif key == b"eXIf":
            need(not parts and profile is None, "late-or-duplicate")
            profile = value
        elif key == b"IDAT":
            need(len(parts) < 1024, "idat-count")
            parts.append(value)
        elif key == b"IEND":
            need(not value and parts, "iend")
            ended = True
        else:
            need(not parts, "after-idat")
            need(key in raster.META, "unclassified-chunk")
            metadata.append((key, value))
        pos = end+4
    need(ended and profile is not None, "missing-end-or-exif")
    return profile, metadata, b"".join(parts)


def ancillary(items, out):
    seen, physical = set(), None
    # Use the unchanged calibration policy, including its pinned ICC fingerprint.
    for key, part in items:
        raster.metadata(key, part, 4, seen, raster.SRGB)
        if key == b"pHYs":
            physical = struct.unpack(">IIB", part)
            need(physical[0] <= 0x7fffffff, "density-range")
    out["chunks"] = ".".join(k.decode("ascii") for k in sorted(seen)) or "none"
    need(not (b"cICP" in seen and seen.intersection((b"sRGB", b"iCCP"))), "multiple-color")
    out["description"] = "explicit" if seen.intersection((b"sRGB", b"iCCP", b"cICP")) else "implicit"
    return physical


def compare(payload, reference, deadline):
    # Compare each opaque RGBA row to the independent expected RGB frame.
    # A numeric match is not a color-managed or display verdict.
    stride = 4*W
    n = H*(stride+1)
    raw = raster.inflate(payload, n, "samples")
    need(len(raw) == n, "sample-size")
    need(type(reference) is bytes and len(reference) == 3*W*H, "no-reference")
    prior = bytearray(stride+4)
    same = True
    for y in range(H):
        need(monotonic() < deadline, "budget")
        offset = y*(stride+1)
        mode = raw[offset]
        need(mode <= 4, "filter")
        line = bytearray(4) + raw[offset+1:offset+1+stride]
        if mode:
            for j in range(4, len(line)):
                a, b, c = line[j-4], prior[j], prior[j-4]
                if mode == 4:
                    estimate = a+b-c
                    da, db, dc = abs(estimate-a), abs(estimate-b), abs(estimate-c)
                    bias = a if da <= db and da <= dc else b if db <= dc else c
                else:
                    bias = a if mode == 1 else b if mode == 2 else (a+b)//2
                line[j] = (line[j]+bias) & 255
        need(line[7::4] == b"\xff"*W, "alpha")
        row = reference[y*3*W:(y+1)*3*W]
        for channel in range(3):
            same &= line[4+channel::4] == row[channel::3]
        prior = line
    return "equal" if same else "different"


def correlation(out, apple):
    # Missing projections do not imply absence of metadata in the original file.
    state = apple_state(apple)
    if state != "observed":
        return state
    if out["tiff"] != "subset" or out["ancillary"] != "checked":
        return "unknown"
    if out["density"] == "conflict" or out["samples"] == "different":
        return "conflict"
    _, _, top, orient, color, dims, spacing_kind, scope, _ = apple.split(".")
    if ((out["child"] > 0) != (scope in ("both", "exif")) or
            (out["angle"] == "identity") != (orient == "one") or
            (out["angle"] == "identity" and top != "one") or
            (out["color"] == "srgb") != (color == "one") or
            (out["exsize"] == "match") != (dims == "match") or
            (out["spacing"] != "absent") != (spacing_kind == "square")):
        return "projection-gap"
    if out["samples"] != "equal":
        return "unknown"
    return "categories-only"


def category(error):
    # Do not propagate unexpected messages even from another reader.
    if type(error) is Stop:
        return str(error)
    if str(error) in (
        "unsupported-metadata", "duplicate", "intent", "profile-conflict", "gamma", "primaries",
        "density-size", "density", "precision", "color-space", "icc-envelope", "icc-name",
        "icc-deflate", "icc-limit", "icc-truncated", "icc-trailing", "icc-header", "icc-binding",
        "icc-unrecognized", "samples-deflate", "samples-limit", "samples-truncated", "samples-trailing",
    ):
        return str(error)
    return "instrument-error"


def diagnose(data, expected, apple):
    """Only the exact, refused four-channel envelope. Always HOLD."""
    out = dict(decision="HOLD", envelope="pending", tiff="unread", order="unknown",
               root=0, child=0, angle="absent", color="absent", size="absent",
               exsize="absent", version="absent", spacing="absent", ancillary="unread",
               chunks="unread", description="unknown", density="unknown",
               samples="unread", projection="unknown")
    end = monotonic() + 5
    try:
        profile, chunks, stream = unpack_png(data)
        out["envelope"] = "framed"
    except Stop as error:
        out["envelope"] = str(error)
        return out
    try:
        ex = tiff(profile, out)
        out["tiff"] = "subset"
    except Stop as error:
        out["tiff"] = str(error)
    try:
        phys = ancillary(chunks, out)
        out["ancillary"] = "checked"
        if out["tiff"] == "subset":
            out["density"] = spacing(ex, phys)
    except (Stop, raster.RasterError) as error:
        out["ancillary"] = category(error)
    try:
        out["samples"] = compare(stream, expected, end)
    except (Stop, raster.RasterError) as error:
        out["samples"] = category(error)
    out["projection"] = correlation(out, apple)
    return out


def report(data, expected, apple):
    # No exception text from the platform or general exception objects.
    try:
        fields = diagnose(data, expected, apple)
        line = " ".join(f"{k}={v}" for k, v in fields.items())
        need(len(line) <= 512 and re.fullmatch(r"[a-zA-Z0-9 .=-]+", line), "output")
        return line
    except Exception:
        return "decision=HOLD envelope=instrument-error"
