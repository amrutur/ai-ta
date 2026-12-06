"""Point clouds: PLY / PCD / LAS / LAZ readers, canonical PLY, views (v2.pointcloud)."""

import io
import struct

import numpy as np
import pytest

from v2 import pointcloud as P

RNG = np.random.default_rng(7)


def scan(n=2000, centred=True):
    """A ring of points around a sensor at the origin, plus a ground plane."""
    a = RNG.uniform(-np.pi, np.pi, n)
    r = RNG.uniform(2, 30, n)
    x, y = r * np.cos(a), r * np.sin(a)
    if not centred:
        x, y = x + 100, y + 200
    z = RNG.uniform(-1.5, 2.0, n)
    return x.astype(np.float32), y.astype(np.float32), z.astype(np.float32), RNG.uniform(0, 255, n).astype(np.float32)


def lzf_compress(data: bytes) -> bytes:
    """Greedy LZF compressor (liblzf format), for fixtures."""
    out, lit, i, n, table = bytearray(), bytearray(), 0, len(data), {}

    def flush():
        while lit:
            chunk = lit[:32]
            out.append(len(chunk) - 1)
            out.extend(chunk)
            del lit[:32]
    while i < n:
        key = data[i:i + 3]
        ref = table.get(key) if len(key) == 3 else None
        table[key] = i
        if ref is not None and i - ref - 1 < 8192:
            length = 3
            while i + length < n and length < 264 and data[ref + length] == data[i + length]:
                length += 1
            flush()
            off, L = i - ref - 1, length - 2
            if L < 7:
                out.append((L << 5) | (off >> 8))
            else:
                out.extend([(7 << 5) | (off >> 8), L - 7])
            out.append(off & 255)
            i += length
        else:
            lit.append(data[i])
            i += 1
    flush()
    return bytes(out)


# ---------------------------------------------------------------------------
# PLY
# ---------------------------------------------------------------------------

def ply_bytes(x, y, z, i, fmt="binary_little_endian"):
    head = (f"ply\nformat {fmt} 1.0\ncomment made by a test\nelement vertex {len(x)}\n"
            "property float x\nproperty float y\nproperty float z\nproperty float intensity\n"
            "element face 0\nproperty list uchar int vertex_indices\nend_header\n").encode()
    if fmt == "ascii":
        return head + "\n".join(f"{a} {b} {c} {d}" for a, b, c, d in zip(x, y, z, i, strict=True)).encode() + b"\n"
    e = "<" if fmt == "binary_little_endian" else ">"
    arr = np.empty(len(x), dtype=[("x", e + "f4"), ("y", e + "f4"), ("z", e + "f4"), ("i", e + "f4")])
    arr["x"], arr["y"], arr["z"], arr["i"] = x, y, z, i
    return head + arr.tobytes()


@pytest.mark.parametrize("fmt", ["binary_little_endian", "binary_big_endian", "ascii"])
def test_ply_formats(fmt):
    x, y, z, i = scan(500)
    pc = P.read_ply(ply_bytes(x, y, z, i, fmt))
    assert len(pc) == 500 and list(pc.fields) == ["x", "y", "z", "intensity"]
    np.testing.assert_allclose(pc.fields["x"], x, rtol=1e-6)
    np.testing.assert_allclose(pc.fields["intensity"], i, rtol=1e-6)


def test_canonical_ply_round_trip_keeps_offset():
    pc = P.PointCloud({"x": np.array([1.5, -2.0], np.float32), "y": np.array([0.25, 3], np.float32),
                       "z": np.array([0, 1], np.float32), "red": np.array([255, 0], np.uint8),
                       "green": np.array([0, 128], np.uint8), "blue": np.array([3, 4], np.uint8)},
                      offset=(500000.0, 4100000.0, 12.5), source="las")
    data = P.write_ply(pc)
    assert data.startswith(b"ply\nformat binary_little_endian 1.0\n") and b"comment aita offset 500000.000000" in data
    back = P.read_ply(data)
    assert back.offset == (500000.0, 4100000.0, 12.5)
    for k in pc.fields:
        np.testing.assert_array_equal(back.fields[k], pc.fields[k])


def test_ply_errors():
    with pytest.raises(P.PointCloudError):
        P.read_ply(b"not a ply")
    x, y, z, i = scan(10)
    with pytest.raises(P.PointCloudError, match="shorter"):
        P.read_ply(ply_bytes(x, y, z, i)[:-20])
    with pytest.raises(P.PointCloudError, match="no x, y, z"):
        P.read_ply(b"ply\nformat ascii 1.0\nelement vertex 1\nproperty float a\nend_header\n1\n")


# ---------------------------------------------------------------------------
# PCD
# ---------------------------------------------------------------------------

def pcd_bytes(x, y, z, i, data="binary", rgb=None):
    fields, sizes, types, cols = ["x", "y", "z", "intensity"], [4] * 4, ["F"] * 4, [x, y, z, i]
    if rgb is not None:
        fields.append("rgb"), sizes.append(4), types.append("F")
        cols.append(rgb.view(np.float32))
    head = (f"# .PCD v0.7 - Point Cloud Data file format\nVERSION 0.7\nFIELDS {' '.join(fields)}\n"
            f"SIZE {' '.join(map(str, sizes))}\nTYPE {' '.join(types)}\nCOUNT {' '.join(['1'] * len(fields))}\n"
            f"WIDTH {len(x)}\nHEIGHT 1\nVIEWPOINT 0 0 0 1 0 0 0\nPOINTS {len(x)}\nDATA {data}\n").encode()
    if data == "ascii":
        return head + "\n".join(" ".join(repr(float(c[k])) for c in cols) for k in range(len(x))).encode() + b"\n"
    if data == "binary":
        arr = np.empty(len(x), dtype=[(f, "<f4") for f in fields])
        for f, c in zip(fields, cols, strict=True):
            arr[f] = c
        return head + arr.tobytes()
    raw = b"".join(np.asarray(c, "<f4").tobytes() for c in cols)  # column-major
    comp = lzf_compress(raw)
    return head + struct.pack("<II", len(comp), len(raw)) + comp


@pytest.mark.parametrize("data", ["ascii", "binary", "binary_compressed"])
def test_pcd_formats_preserve_points(data):
    x, y, z, i = scan(800)
    i = np.round(i)  # compressible, like real intensity
    rgb = ((np.arange(800) % 256).astype(np.uint32) << 16 | 7 << 8 | 9)
    pc = P.read_pcd(pcd_bytes(x, y, z, i, data, rgb))
    assert len(pc) == 800
    np.testing.assert_allclose(pc.fields["x"], x, rtol=1e-6)
    np.testing.assert_allclose(pc.fields["z"], z, rtol=1e-6)
    assert pc.fields["red"][:3].tolist() == [0, 1, 2] and set(pc.fields["green"]) == {7}
    # Converted to canonical PLY with every point preserved.
    back = P.read_ply(P.write_ply(pc))
    np.testing.assert_array_equal(back.fields["y"], pc.fields["y"])


def test_lzf_back_references_and_corruption():
    raw = b"abcabcabcabcabc" * 50 + bytes(range(200))
    assert P.lzf_decompress(lzf_compress(raw), len(raw)) == raw
    assert len(lzf_compress(raw)) < len(raw) / 3
    with pytest.raises(P.PointCloudError):
        P.lzf_decompress(bytes([0x20, 0x05]), 10)  # reference before the start


# ---------------------------------------------------------------------------
# LAS / LAZ (laspy)
# ---------------------------------------------------------------------------

def las_bytes(x, y, z, compress=False, intensity=None, classification=None):
    import laspy
    hdr = laspy.LasHeader(point_format=3, version="1.4")
    hdr.scales = np.array([0.001, 0.001, 0.001])
    hdr.offsets = np.array([500000.0, 4100000.0, 0.0])
    las = laspy.LasData(hdr)
    las.x, las.y, las.z = x, y, z
    if intensity is not None:
        las.intensity = intensity
    if classification is not None:
        las.classification = classification
    buf = io.BytesIO()
    las.write(buf, do_compress=compress)
    return buf.getvalue()


@pytest.mark.parametrize("compress", [False, True], ids=["las", "laz"])
def test_las_and_laz_convert_with_points_preserved(compress):
    n = 1500
    x = 500000 + RNG.uniform(0, 80, n)
    y = 4100000 + RNG.uniform(0, 60, n)
    z = RNG.uniform(10, 30, n)
    data = las_bytes(x, y, z, compress, intensity=RNG.integers(0, 4000, n).astype(np.uint16),
                     classification=np.where(z < 15, 2, 5).astype(np.uint8))
    pc = P.read_las(data, "laz" if compress else "las")
    assert len(pc) == n and pc.offset == (500000.0, 4100000.0, 0.0)
    assert pc.meta["las_version"] == "1.4" and pc.meta["scale"] == [0.001] * 3
    # Relative float32 coordinates keep millimetre precision.
    np.testing.assert_allclose(pc.fields["x"] + pc.offset[0], x, atol=0.0011)
    np.testing.assert_allclose(pc.fields["y"] + pc.offset[1], y, atol=0.0011)
    back = P.read_ply(P.write_ply(pc))
    assert len(back) == n and back.offset == pc.offset
    np.testing.assert_array_equal(back.fields["classification"], pc.fields["classification"])
    assert "Classes: " in P.summary(pc) and "relative to offset (500000.000" in P.summary(pc)


def test_bad_las():
    with pytest.raises(P.PointCloudError):
        P.read_las(b"LASF" + b"\x00" * 400)


# ---------------------------------------------------------------------------
# Views and summary
# ---------------------------------------------------------------------------

def test_views_for_a_sensor_scan_and_a_survey():
    from PIL import Image
    x, y, z, i = scan(3000)
    pc = P.PointCloud({"x": x, "y": y, "z": z, "intensity": i}, source="pcd")
    views = P.render_views(pc, 256)
    assert set(views) == {"bev", "front", "range"}
    for png in views.values():
        im = Image.open(io.BytesIO(png))
        assert im.format == "PNG" and max(im.size) <= 1024
    assert max(Image.open(io.BytesIO(views["bev"])).size) == 256
    text = P.summary(pc, "lab.pcd")
    assert text.startswith("Point cloud lab.pcd: 3,000 points") and "Range from the sensor" in text
    assert "range image" in text
    sx, sy, sz, si = scan(3000, centred=False)
    survey = P.PointCloud({"x": sx, "y": sy, "z": sz}, source="ply")
    assert set(P.render_views(survey, 128)) == {"bev", "front", "side"}
    assert "side (y-z" in P.summary(survey)


def test_read_any_dispatch():
    x, y, z, i = scan(20)
    assert len(P.read_any("ply", ply_bytes(x, y, z, i))) == 20
    assert len(P.read_any("pcd", pcd_bytes(x, y, z, i))) == 20
    with pytest.raises(P.PointCloudError):
        P.read_any("xyz", b"")
