"""Durations from audio/video container headers (v2.avinfo)."""

import asyncio
import io
import shutil
import struct
import subprocess
import wave

import pytest

from v2 import avinfo


def dur(ctype: str, data: bytes):
    reads = []

    async def read(start, length):
        reads.append((start, length))
        return data[start:start + length]
    return asyncio.run(avinfo.duration(ctype, read, len(data))), reads


def box(kind: bytes, body: bytes) -> bytes:
    return struct.pack(">I4s", 8 + len(body), kind) + body


def mvhd(seconds, timescale=600, version=0):
    if version == 1:
        body = b"\x01\x00\x00\x00" + struct.pack(">QQIQ", 0, 0, timescale, int(seconds * timescale))
    else:
        body = b"\x00\x00\x00\x00" + struct.pack(">IIII", 0, 0, timescale, int(seconds * timescale))
    return box(b"mvhd", body + b"\x00" * 80)


def test_mp4_moov_at_end_is_found_with_few_small_reads():
    data = box(b"ftyp", b"isom" * 4) + box(b"free", b"") + box(b"mdat", b"\x00" * 300_000) \
        + box(b"moov", box(b"udta", b"x" * 10) + mvhd(93.5))
    d, reads = dur("video/mp4", data)
    assert d == pytest.approx(93.5) and len(reads) <= 5 and all(n <= avinfo.HEAD for _, n in reads)


def test_mp4_variants():
    largesize = struct.pack(">I4sQ", 1, b"mdat", 16 + 100) + b"\x00" * 100
    data = box(b"ftyp", b"qt  ") + largesize + box(b"moov", mvhd(12, timescale=90000, version=1))
    assert dur("video/quicktime", data)[0] == pytest.approx(12)
    assert dur("audio/mp4", box(b"ftyp", b"M4A ") + box(b"moov", mvhd(200)))[0] == pytest.approx(200)
    assert dur("video/mp4", box(b"ftyp", b"isom") + box(b"mdat", b""))[0] is None


def ebml(eid: int, body: bytes) -> bytes:
    ib = eid.to_bytes((eid.bit_length() + 7) // 8, "big")
    return ib + (0x01 << 56 | len(body)).to_bytes(8, "big") + body  # 8-byte size vint


def test_webm_duration_and_live_recordings():
    header = ebml(0x1A45DFA3, ebml(0x4282, b"webm"))
    info = ebml(0x1549A966, ebml(0x2AD7B1, (1_000_000).to_bytes(3, "big")) + ebml(0x4489, struct.pack(">d", 45_250.0)))
    data = header + ebml(0x18538067, ebml(0x114D9B74, b"\x00" * 20) + info + ebml(0x1F43B675, b"\x00" * 50))
    assert dur("video/webm", data)[0] == pytest.approx(45.25)
    no_duration = header + ebml(0x18538067, ebml(0x1549A966, ebml(0x2AD7B1, b"\x0f\x42\x40")))
    assert dur("video/webm", no_duration)[0] is None  # MediaRecorder output: unknown


def test_wav():
    buf = io.BytesIO()
    with wave.open(buf, "wb") as w:
        w.setnchannels(2)
        w.setsampwidth(2)
        w.setframerate(16000)
        w.writeframes(b"\x00\x00" * 2 * 16000 * 3)
    assert dur("audio/wav", buf.getvalue())[0] == pytest.approx(3.0)


def test_flac():
    bits = (44100 << 44) | (1 << 41) | (15 << 36) | (44100 * 7)
    streaminfo = b"\x00\x10\x00\x10" + b"\x00" * 6 + bits.to_bytes(8, "big") + b"\x00" * 16
    data = b"fLaC" + bytes([0x80, 0, 0, 34]) + streaminfo
    assert dur("audio/flac", data)[0] == pytest.approx(7.0)


def mp3_frame_header(kbps_idx=9, rate_idx=0, mode=0):
    return bytes([0xFF, 0xFB, (kbps_idx << 4) | (rate_idx << 2), mode << 6])  # MPEG1 layer III


def test_mp3_xing_and_cbr():
    side = b"\x00" * 32
    xing = b"Xing" + struct.pack(">I", 1) + struct.pack(">I", 1000)
    id3 = b"ID3\x04\x00\x00" + bytes([0, 0, 0x10, 0]) + b"\x00" * 2048  # 2048-byte tag
    data = id3 + mp3_frame_header() + side + xing + b"\x00" * 500
    assert dur("audio/mpeg", data)[0] == pytest.approx(1000 * 1152 / 44100)
    cbr = mp3_frame_header(kbps_idx=9) + b"\x00" * (128_000 // 8 * 10 - 4)  # 128 kbps for 10 s
    assert dur("audio/mpeg", cbr)[0] == pytest.approx(10.0, rel=1e-3)


def ogg_page(granule: int, packet: bytes, header_type=0) -> bytes:
    return b"OggS\x00" + bytes([header_type]) + struct.pack("<qIII", granule, 1, 0, 0) + bytes([1, len(packet)]) + packet


def test_ogg_opus_and_vorbis():
    opus = ogg_page(0, b"OpusHead\x01\x02" + struct.pack("<H", 312) + b"\x00" * 7, 2) + b"\x00" * 100 \
        + ogg_page(48000 * 5 + 312, b"\x00" * 10, 4)
    assert dur("audio/ogg", opus)[0] == pytest.approx(5.0)
    vorbis = ogg_page(0, b"\x01vorbis" + struct.pack("<IBI", 0, 2, 22050) + b"\x00" * 10, 2) \
        + ogg_page(22050 * 2, b"\x00" * 10, 4)
    assert dur("audio/ogg", vorbis)[0] == pytest.approx(2.0)


def test_garbage_and_unknown_types():
    assert dur("audio/mpeg", b"\x00" * 100)[0] is None
    assert dur("audio/ogg", b"OggS" + b"\x00" * 10)[0] is None
    assert dur("image/png", b"\x89PNG")[0] is None


# ---------------------------------------------------------------------------
# Real files, when ffmpeg is available (not on every CI runner)
# ---------------------------------------------------------------------------

FFMPEG = shutil.which("ffmpeg")
CASES = [
    ("audio/wav", "wav", ["-f", "lavfi", "-i", "sine=duration=3.2"]),
    ("audio/mpeg", "mp3", ["-f", "lavfi", "-i", "sine=duration=3.2", "-b:a", "96k"]),
    ("audio/flac", "flac", ["-f", "lavfi", "-i", "sine=duration=3.2"]),
    ("audio/ogg", "ogg", ["-f", "lavfi", "-i", "sine=duration=3.2", "-c:a", "libopus"]),
    ("audio/ogg", "oga", ["-f", "lavfi", "-i", "sine=duration=3.2", "-c:a", "libvorbis", "-f", "ogg"]),
    ("audio/mp4", "m4a", ["-f", "lavfi", "-i", "sine=duration=3.2", "-c:a", "aac"]),
    ("video/mp4", "mp4", ["-f", "lavfi", "-i", "testsrc=duration=3.2:size=64x48:rate=10", "-pix_fmt", "yuv420p"]),
    ("video/quicktime", "mov", ["-f", "lavfi", "-i", "testsrc=duration=3.2:size=64x48:rate=10"]),
    ("video/webm", "webm", ["-f", "lavfi", "-i", "testsrc=duration=3.2:size=64x48:rate=10", "-c:v", "libvpx"]),
]


@pytest.mark.skipif(FFMPEG is None, reason="ffmpeg not installed")
@pytest.mark.parametrize("ctype,ext,args", CASES, ids=[f"{c[1]}-{c[2][-1]}" for c in CASES])
def test_real_files(tmp_path, ctype, ext, args):
    out = tmp_path / f"x.{ext}"
    r = subprocess.run([FFMPEG, "-y", "-loglevel", "error", *args, str(out)], capture_output=True)
    if r.returncode != 0:
        pytest.skip(f"encoder unavailable: {r.stderr[:100]!r}")
    assert dur(ctype, out.read_bytes())[0] == pytest.approx(3.2, abs=0.15)
