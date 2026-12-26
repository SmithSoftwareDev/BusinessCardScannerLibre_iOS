"""Bounded decoder for our opaque, non-interlaced, 8-bit calibration PNGs only."""
from hashlib import sha256
import struct
import zlib
from functools import lru_cache

W, H = 1050, 600


def guard(test):
    if not test:
        raise ValueError("Invalid calibration raster")


def rgba_digest(rgb_bytes):
    guard(len(rgb_bytes) == W*H*3)
    frame = bytearray(b'\xff' * (W*H*4))
    for i in range(3):
        frame[i::4] = rgb_bytes[i::3]
    return sha256(frame).hexdigest()


def metadata(key, part, channels, seen, profile):
    # Only the calibration sRGB interpretation is admissible. Never ignore an EXIF transform.
    guard(key not in seen and key in (b'gAMA', b'cHRM', b'sRGB', b'iCCP', b'pHYs', b'sBIT', b'cICP'))
    seen.add(key)
    if key == b'sRGB':
        guard(len(part) == 1 and part[0] <= 3 and b'iCCP' not in seen)
    elif key == b'gAMA':
        guard(part == struct.pack(">I", 45455))
    elif key == b'cHRM':
        guard(part == struct.pack(">8I",31270,32900,64000,33000,30000,60000,15000,6000))
    elif key == b'pHYs':
        guard(len(part)==9)
        x,y,unit=struct.unpack(">IIB",part)
        guard(x==y and x>0 and unit in (0,1))
    elif key == b'sBIT':
        guard(part == bytes([8]*channels))
    elif key == b'cICP':
        guard(part == bytes([1,13,0,1]))
    elif key == b'iCCP':
        name,sep,value = part.partition(b'\x00')
        guard(b'sRGB' not in seen and 1<=len(name)<=79 and sep and value[:1]==b'\x00')
        guard(all(32<=x<=126 or x>=161 for x in name) and name==name.strip() and b'  ' not in name)
        dec=zlib.decompressobj()
        try:
            icc=dec.decompress(value[1:],262145)
        except zlib.error:
            raise ValueError("Invalid profile") from None
        guard(dec.eof and not dec.unused_data and not dec.unconsumed_tail and 132<=len(icc)<=262144)
        guard(int.from_bytes(icc[:4],"big")==len(icc) and icc[36:40]==b'acsp' and icc[16:20]==b'RGB ')
        guard(sha256(icc).hexdigest()==profile)


@lru_cache(maxsize=2)
def rgb(data, profile=None):
    guard(0 < len(data) <= 4 * 1024 * 1024 and data[:8] == b"\x89PNG\r\n\x1a\n")
    start, pieces, end, channels = 8, [], False, None
    seen=set()
    while start < len(data):
        guard(not end and start + 12 <= len(data))
        size, key = struct.unpack_from(">I4s", data, start)
        stop = start + 8 + size
        guard(stop + 4 <= len(data))
        guard(zlib.crc32(data[start+4:stop]) == struct.unpack_from(">I", data, stop)[0])
        part = data[start+8:stop]
        if key == b'IHDR':
            guard(start == 8 and size == 13)
            w, h, bits, color, comp, filt, interlace = struct.unpack(">IIBBBBB", part)
            guard((w,h,bits,comp,filt,interlace) == (W,H,8,0,0,0) and color in (2,6))
            channels = 3 if color == 2 else 4
        elif key == b'IDAT':
            guard(channels and len(pieces) < 1024)
            pieces.append(part)
        elif key == b'IEND':
            guard(size == 0 and pieces)
            end = True
        else:
            guard(channels and not pieces)
            metadata(key,part,channels,seen,profile)
        start = stop + 4
    guard(end)
    if profile is not None:
        print("Raster channels",channels,"metadata",",".join(k.decode() for k in sorted(seen)) or "none")
    row = W * channels
    limit = (row + 1) * H
    dec = zlib.decompressobj()
    try:
        raw = dec.decompress(b''.join(pieces), limit + 1)
    except zlib.error:
        raise ValueError("Invalid IDAT") from None
    guard(dec.eof and not dec.unused_data and not dec.unconsumed_tail and len(raw) == limit)
    prev = bytearray(row)
    result = bytearray()
    for j in range(0, limit, row+1):
        mode = raw[j]
        guard(mode <= 4)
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
            guard(line[3::4] == b'\xff'*W)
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
