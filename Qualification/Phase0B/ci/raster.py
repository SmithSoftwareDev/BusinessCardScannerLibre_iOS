"""Bounded decoder for our opaque, non-interlaced, 8-bit calibration PNGs only."""
from hashlib import sha256
import struct
import zlib
from functools import lru_cache

W, H = 1050, 600


# Observed fingerprint of the sRGB space used by the pinned native renderer.
SRGB = "2b3aa1645779a9e634744faf9b01e9102b0c9b88fd6deced7934df86b949af7e"
META = (b'gAMA', b'cHRM', b'sRGB', b'iCCP', b'pHYs', b'sBIT', b'cICP')
# Identification for refusal only. No payload text or arbitrary four-byte names.
KNOWN = META + (b'IHDR', b'IDAT', b'IEND', b'eXIf', b'tRNS', b'PLTE', b'bKGD',
                b'tIME', b'tEXt', b'zTXt', b'iTXt', b'acTL', b'fcTL', b'fdAT', b'CgBI')


class RasterError(ValueError):
    """Fixed failure reason and bounded chunk context."""


def guard(test, reason="geometry"):
    if not test:
        raise RasterError(reason)


def inflate(data, limit, stage):
    dec = zlib.decompressobj()
    try:
        raw = dec.decompress(data, limit+1)
    except zlib.error:
        raise RasterError(stage+"-deflate") from None
    guard(len(raw)<=limit and not dec.unconsumed_tail, stage+"-limit")
    guard(dec.eof, stage+"-truncated")
    guard(not dec.unused_data, stage+"-trailing")
    return raw


def rgba_digest(rgb_bytes):
    guard(len(rgb_bytes) == W*H*3)
    frame = bytearray(b'\xff' * (W*H*4))
    for i in range(3):
        frame[i::4] = rgb_bytes[i::3]
    return sha256(frame).hexdigest()


def metadata(key, part, channels, seen, profile):
    # Only the calibration sRGB interpretation is admissible. Never ignore an EXIF transform.
    guard(key in META, "unsupported-metadata")
    guard(key not in seen, "duplicate")
    seen.add(key)
    if key == b'sRGB':
        guard(len(part)==1 and part[0]<=3, "intent")
        guard(b'iCCP' not in seen, "profile-conflict")
    elif key == b'gAMA':
        guard(part == struct.pack(">I",45455), "gamma")
    elif key == b'cHRM':
        guard(part == struct.pack(">8I",31270,32900,64000,33000,30000,60000,15000,6000), "primaries")
    elif key == b'pHYs':
        guard(len(part)==9, "density-size")
        x,y,unit=struct.unpack(">IIB",part)
        guard(x==y and x>0 and unit in (0,1), "density")
    elif key == b'sBIT':
        guard(part == bytes([8]*channels), "precision")
    elif key == b'cICP':
        guard(part == bytes([1,13,0,1]), "color-space")
    elif key == b'iCCP':
        name,sep,value = part.partition(b'\x00')
        guard(b'sRGB' not in seen, "profile-conflict")
        guard(1<=len(name)<=79 and sep and value[:1]==b'\x00', "icc-envelope")
        guard(all(32<=x<=126 or x>=161 for x in name) and name==name.strip() and b'  ' not in name, "icc-name")
        icc=inflate(value[1:],262144,"icc")
        guard(len(icc)>=132 and int.from_bytes(icc[:4],"big")==len(icc) and
              icc[36:40]==b'acsp' and icc[16:20]==b'RGB ', "icc-header")
        guard(sha256(icc).hexdigest()==profile, "icc-binding")
        guard(profile==SRGB, "icc-unrecognized")


@lru_cache(maxsize=2)
def rgb(data, profile=None):
    guard(0 < len(data) <= 4*1024*1024, "file-size")
    guard(data[:8] == b"\x89PNG\r\n\x1a\n", "signature")
    start, pieces, end, channels = 8, [], False, None
    seen=set()
    while start < len(data):
        guard(not end, "after-end")
        guard(start+12 <= len(data), "chunk-header")
        size, key = struct.unpack_from(">I4s", data, start)
        stop = start + 8 + size
        try:
            guard(stop+4 <= len(data), "chunk-size")
            guard(zlib.crc32(data[start+4:stop]) == struct.unpack_from(">I",data,stop)[0], "crc")
            part = data[start+8:stop]
            if key == b'IHDR':
                guard(start==8 and size==13, "header-order-or-size")
                w,h,bits,color,comp,filt,interlace = struct.unpack(">IIBBBBB",part)
                guard((w,h)==(W,H), "dimensions")
                guard(bits==8, "bit-depth")
                guard(color in (2,6), "color-type")
                guard((comp,filt,interlace)==(0,0,0), "coding")
                channels = 3 if color==2 else 4
            elif key == b'IDAT':
                guard(channels and len(pieces)<1024, "data-order-or-count")
                pieces.append(part)
            elif key == b'IEND':
                guard(size==0 and pieces, "end-order-or-size")
                end = True
            else:
                guard(channels, "before-header")
                guard(not pieces, "after-data")
                metadata(key,part,channels,seen,profile)
        except RasterError as error:
            kind=key.decode("ascii") if key in KNOWN else "other"
            phase="post-IDAT" if pieces else "pre-IDAT"
            length="tiny" if size<=16 else "small" if size<=1024 else "large" if size<=262144 else "over256k"
            raise RasterError(f"{phase}/{kind}/{length}/c{channels or 0}/{error}") from None
        start = stop + 4
    guard(end, "missing-end")
    if profile is not None:
        print("Raster channels",channels,"metadata",",".join(k.decode() for k in sorted(seen)) or "none")
    row = W*channels
    limit = (row+1)*H
    raw = inflate(b''.join(pieces), limit, "pixels")
    guard(len(raw)==limit, "pixel-length")
    prev = bytearray(row)
    result = bytearray()
    for j in range(0, limit, row+1):
        mode = raw[j]
        guard(mode <= 4, "filter")
        line = bytearray(raw[j+1:j+1+row])
        if mode:
            for i in range(row):
                a = line[i-channels] if i >= channels else 0
                b = prev[i]
                c = prev[i-channels] if i >= channels else 0
                if mode == 4:
                    pa,pb,pc = abs(b-c),abs(a-c),abs(a+b-2*c)
                    v = a if pa <= pb and pa <= pc else b if pb <= pc else c
                else:
                    v = a if mode == 1 else b if mode == 2 else (a+b)//2
                line[i] = (line[i]+v)&255
        prev = line
        if channels == 4:
            guard(line[3::4] == b'\xff'*W, "alpha")
            result.extend(v for i,v in enumerate(line) if i%4!=3)
        else:
            result.extend(line)
    return bytes(result)


def annotated(source, expected, found):
    """Expected frames are outside the printed bounds. Detected frames are inside."""
    import math
    pixels = bytearray(rgb(source))
    for boxes, color, depth, pad in ((expected,b'\x00\x80\xe6',3,3),(found,b'\xe6\x40\x00',2,0)):
        for x,y,w,h in boxes:
            l,t = max(0,math.floor(x)-pad),max(0,math.floor(y)-pad)
            r,b = min(W,math.ceil(x+w)+pad),min(H,math.ceil(y+h)+pad)
            guard(l < r and t < b)
            for v in range(t,b):
                spans = [(l,r)] if min(v-t,b-1-v)<depth else [(l,min(l+depth,r)),(max(l,r-depth),r)]
                for a,z in spans:
                    pixels[(v*W+a)*3:(v*W+z)*3] = color*(z-a)
    return bytes(pixels)
