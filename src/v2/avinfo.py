"""Audio and video durations from container headers (ARCHITECTURE §15.3).

Only headers are read, through ranged reads, so a 100 MB video costs a few
small requests and no ffmpeg is needed in the image::

    seconds = await duration(content_type, read, size)

where ``read(start, length) -> bytes`` is async. Returns None when the
container does not record a duration (e.g. live-recorded WebM).

Covered: MP4 / QuickTime / M4A (``mvhd``), WebM/Matroska (Segment Info),
WAV, FLAC (STREAMINFO), MP3 (Xing/Info, VBRI, else constant bitrate), Ogg
Vorbis/Opus (last page's granule position).
"""

from __future__ import annotations

import struct
from collections.abc import Awaitable, Callable

Reader = Callable[[int, int], Awaitable[bytes]]
HEAD = 65536


async def duration(content_type: str, read: Reader, size: int) -> float | None:
    fn = {
        "video/mp4": _mp4, "video/quicktime": _mp4, "audio/mp4": _mp4,
        "video/webm": _webm, "audio/wav": _wav, "audio/flac": _flac,
        "audio/mpeg": _mp3, "audio/ogg": _ogg,
    }.get(content_type)
    if fn is None:
        return None
    try:
        d = await fn(read, size)
    except (struct.error, IndexError, ValueError, ZeroDivisionError):
        return None
    return d if d is not None and d >= 0 else None


# -- ISO base media (MP4, MOV, M4A) -------------------------------------------

async def _mp4(read: Reader, size: int) -> float | None:
    pos = 0
    for _ in range(64):  # top-level boxes: ftyp, free, mdat, moov, ...
        if pos + 8 > size:
            return None
        h = await read(pos, 16)
        box_size, kind = struct.unpack(">I4s", h[:8])
        header = 8
        if box_size == 1:
            box_size, header = struct.unpack(">Q", h[8:16])[0], 16
        elif box_size == 0:
            box_size = size - pos
        if box_size < header:
            return None
        if kind == b"moov":
            body = await read(pos + header, min(box_size - header, HEAD))
            return _mvhd(body)
        pos += box_size
    return None


def _mvhd(moov: bytes) -> float | None:
    i = 0
    while i + 8 <= len(moov):
        n, kind = struct.unpack(">I4s", moov[i:i + 8])
        if kind == b"mvhd":
            b = moov[i + 8:]
            if b[0] == 1:
                timescale, dur = struct.unpack(">IQ", b[20:32])
            else:
                timescale, dur = struct.unpack(">II", b[12:20])
            return dur / timescale if timescale else None
        if n < 8:
            return None
        i += n
    return None


# -- Matroska / WebM -----------------------------------------------------------

def _vint(b: bytes, i: int, keep_marker: bool) -> tuple[int, int]:
    first = b[i]
    length = 1
    while length <= 8 and not first & (0x80 >> (length - 1)):
        length += 1
    if length > 8:
        raise ValueError("bad EBML vint")
    value = first if keep_marker else first & (0xFF >> length)
    for k in range(1, length):
        value = (value << 8) | b[i + k]
    return value, i + length


async def _webm(read: Reader, size: int) -> float | None:
    b = await read(0, HEAD)
    i, scale, dur = 0, 1_000_000, None
    unknown = {(1 << (7 * n)) - 1 for n in range(1, 9)}
    while i < len(b):
        eid, j = _vint(b, i, True)
        n, k = _vint(b, j, False)
        if eid in (0x18538067, 0x1549A966):        # Segment, Info: descend
            i = k
            continue
        if eid == 0x2AD7B1:                          # TimecodeScale (ns)
            scale = int.from_bytes(b[k:k + n], "big")
        elif eid == 0x4489:                          # Duration (float, in timecode units)
            dur = struct.unpack(">f" if n == 4 else ">d", b[k:k + n])[0]
        elif eid == 0x1F43B675:                      # Cluster: media data starts
            break
        if n in unknown and eid != 0x1A45DFA3:
            break
        i = k + n
    return dur * scale / 1e9 if dur is not None else None


# -- WAV, FLAC -------------------------------------------------------------------

async def _wav(read: Reader, size: int) -> float | None:
    b = await read(0, HEAD)
    if b[:4] != b"RIFF" or b[8:12] != b"WAVE":
        return None
    i, byte_rate = 12, None
    while i + 8 <= len(b):
        cid, n = b[i:i + 4], struct.unpack("<I", b[i + 4:i + 8])[0]
        if cid == b"fmt ":
            byte_rate = struct.unpack("<I", b[i + 16:i + 20])[0]
        elif cid == b"data":
            data = min(n, size - i - 8)
            return data / byte_rate if byte_rate else None
        i += 8 + n + (n & 1)
    return None


async def _flac(read: Reader, size: int) -> float | None:
    b = await read(0, 64)
    if b[:4] != b"fLaC" or b[4] & 0x7F != 0:       # first block must be STREAMINFO
        return None
    bits = int.from_bytes(b[8 + 10:8 + 18], "big")
    rate, total = bits >> 44, bits & ((1 << 36) - 1)
    return total / rate if rate and total else None


# -- MP3 ---------------------------------------------------------------------------

_MP3_BITRATES = {  # (version, layer) -> kbps table (index 1..14)
    (1, 3): [32, 40, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320],
    (1, 2): [32, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320, 384],
    (1, 1): [32, 64, 96, 128, 160, 192, 224, 256, 288, 320, 352, 384, 416, 448],
    (2, 3): [8, 16, 24, 32, 40, 48, 56, 64, 80, 96, 112, 128, 144, 160],
    (2, 2): [8, 16, 24, 32, 40, 48, 56, 64, 80, 96, 112, 128, 144, 160],
    (2, 1): [32, 48, 56, 64, 80, 96, 112, 128, 144, 160, 176, 192, 224, 256],
}
_MP3_RATES = {1: [44100, 48000, 32000], 2: [22050, 24000, 16000], 25: [11025, 12000, 8000]}


async def _mp3(read: Reader, size: int) -> float | None:
    b, base = await read(0, HEAD), 0
    if b[:3] == b"ID3":  # skip the ID3v2 tag (syncsafe size); cover art can make it large
        base = 10 + ((b[6] & 0x7F) << 21 | (b[7] & 0x7F) << 14 | (b[8] & 0x7F) << 7 | (b[9] & 0x7F))
        b = await read(base, HEAD)
    i = 0
    while i + 4 <= len(b) and not (b[i] == 0xFF and b[i + 1] & 0xE0 == 0xE0):
        i += 1
    if i + 4 > len(b):
        return None
    h = int.from_bytes(b[i:i + 4], "big")
    ver_bits, layer_bits = (h >> 19) & 3, (h >> 17) & 3
    version = {3: 1, 2: 2, 0: 25}.get(ver_bits)
    layer = {3: 1, 2: 2, 1: 3}.get(layer_bits)
    br_idx, sr_idx, mode = (h >> 12) & 0xF, (h >> 10) & 3, (h >> 6) & 3
    if version is None or layer is None or not 1 <= br_idx <= 14 or sr_idx == 3:
        return None
    rate = _MP3_RATES[version][sr_idx]
    kbps = _MP3_BITRATES[(1 if version == 1 else 2, layer)][br_idx - 1]
    spf = 384 if layer == 1 else (1152 if layer == 2 or version == 1 else 576)
    side = (32 if mode != 3 else 17) if version == 1 else (17 if mode != 3 else 9)
    x = i + 4 + side
    if b[x:x + 4] in (b"Xing", b"Info") and b[x + 7] & 1:
        frames = struct.unpack(">I", b[x + 8:x + 12])[0]
        return frames * spf / rate
    v = i + 4 + 32
    if b[v:v + 4] == b"VBRI":
        frames = struct.unpack(">I", b[v + 14:v + 18])[0]
        return frames * spf / rate
    audio_bytes = size - (base + i)
    return audio_bytes * 8 / (kbps * 1000)


# -- Ogg (Vorbis, Opus) ---------------------------------------------------------------

async def _ogg(read: Reader, size: int) -> float | None:
    head = await read(0, 4096)
    if head[:4] != b"OggS":
        return None
    packet = head[27 + head[26]:]
    if packet[:8] == b"OpusHead":
        rate, preskip = 48000, struct.unpack("<H", packet[10:12])[0]
    elif packet[:7] == b"\x01vorbis":
        rate, preskip = struct.unpack("<I", packet[12:16])[0], 0
    else:
        return None
    tail = await read(max(0, size - HEAD), HEAD)
    k = tail.rfind(b"OggS")
    if k < 0 or k + 14 > len(tail):
        return None
    granule = struct.unpack("<q", tail[k + 6:k + 14])[0]
    return (granule - preskip) / rate if rate else None
