"""Point clouds: read PLY / PCD / LAS / LAZ, write canonical PLY, render views (ARCHITECTURE §15.3).

Canonical storage is binary little-endian PLY with per-point properties
``x y z`` (float32) and, when the source has them, ``intensity`` (float32),
``ring`` (uint16), ``t`` (float64), ``red green blue`` (uint8) and
``classification`` (uint8). Large georeferenced coordinates (LAS) are
stored relative to an offset, kept in the header as
``comment aita offset <x> <y> <z>`` and in blob metadata, so float32 keeps
millimetre precision.

The model cannot read point clouds, so :func:`render_views` draws a
top-down (BEV) image coloured by height, a front view, and a range image
for sensor-centred scans (a side view otherwise), and :func:`summary`
describes the cloud in text.
"""

from __future__ import annotations

import io
import re
import struct
from dataclasses import dataclass, field

import numpy as np

CANONICAL = (("x", "<f4"), ("y", "<f4"), ("z", "<f4"), ("intensity", "<f4"), ("ring", "<u2"),
             ("t", "<f8"), ("red", "u1"), ("green", "u1"), ("blue", "u1"), ("classification", "u1"))


class PointCloudError(ValueError):
    pass


@dataclass
class PointCloud:
    fields: dict[str, np.ndarray]                     # canonical names only, equal lengths
    offset: tuple[float, float, float] = (0.0, 0.0, 0.0)
    source: str = ""
    meta: dict = field(default_factory=dict)          # e.g. LAS scale, CRS

    def __len__(self) -> int:
        return len(self.fields["x"])

    @property
    def xyz(self) -> np.ndarray:
        return np.stack([self.fields["x"], self.fields["y"], self.fields["z"]], axis=1).astype(np.float64)


_ALIASES = {"x": "x", "y": "y", "z": "z", "intensity": "intensity", "i": "intensity", "reflectivity": "intensity",
            "scalar_intensity": "intensity", "ring": "ring", "t": "t", "time": "t", "timestamp": "t",
            "gps_time": "t", "red": "red", "green": "green", "blue": "blue", "r": "red", "g": "green", "b": "blue",
            "diffuse_red": "red", "diffuse_green": "green", "diffuse_blue": "blue",
            "classification": "classification", "label": "classification"}


def _canonical(raw: dict[str, np.ndarray]) -> dict[str, np.ndarray]:
    out: dict[str, np.ndarray] = {}
    for name, arr in raw.items():
        c = _ALIASES.get(name.lower())
        if c and c not in out:
            out[c] = arr
    if not {"x", "y", "z"} <= set(out):
        raise PointCloudError("The point cloud has no x, y, z fields.")
    dtypes = dict(CANONICAL)
    for c in ("red", "green", "blue"):
        if c in out and out[c].dtype.itemsize > 1:  # 16-bit colour (LAS)
            out[c] = (out[c] >> 8) if out[c].max(initial=0) > 255 else out[c]
    return {c: np.ascontiguousarray(out[c]).astype(dtypes[c]) for c, _ in CANONICAL if c in out}


# ---------------------------------------------------------------------------
# PLY
# ---------------------------------------------------------------------------

_PLY_TYPES = {"char": "i1", "int8": "i1", "uchar": "u1", "uint8": "u1", "short": "i2", "int16": "i2",
              "ushort": "u2", "uint16": "u2", "int": "i4", "int32": "i4", "uint": "u4", "uint32": "u4",
              "float": "f4", "float32": "f4", "double": "f8", "float64": "f8"}


def read_ply(data: bytes) -> PointCloud:
    end = data.find(b"end_header")
    if not data.startswith(b"ply") or end < 0:
        raise PointCloudError("Not a PLY file.")
    body_start = data.index(b"\n", end) + 1
    header = data[:end].decode("latin-1").splitlines()
    fmt, elements, offset = None, [], [0.0, 0.0, 0.0]
    for line in header:
        parts = line.split()
        if not parts:
            continue
        if parts[0] == "format":
            fmt = parts[1]
        elif parts[0] == "element":
            elements.append((parts[1], int(parts[2]), []))
        elif parts[0] == "property" and elements:
            if parts[1] == "list":
                elements[-1][2].append(("__list__", None))
            else:
                elements[-1][2].append((parts[2], _PLY_TYPES.get(parts[1])))
        elif parts[:3] == ["comment", "aita", "offset"]:
            offset = [float(v) for v in parts[3:6]]
    if not elements or elements[0][0] != "vertex":
        raise PointCloudError("PLY: the vertex element must come first.")
    _, n, props = elements[0]
    if any(t is None for _, t in props):
        raise PointCloudError("PLY: list or unknown property types in vertices are not supported.")
    if fmt == "ascii":
        lines = data[body_start:].decode("latin-1").splitlines()[:n]
        table = np.loadtxt(io.StringIO("\n".join(lines)), ndmin=2) if n else np.zeros((0, len(props)))
        raw = {name: table[:, k].astype(t) for k, (name, t) in enumerate(props)}
    elif fmt in ("binary_little_endian", "binary_big_endian"):
        e = "<" if fmt == "binary_little_endian" else ">"
        dt = np.dtype([(name, e + t) for name, t in props])
        if len(data) - body_start < n * dt.itemsize:
            raise PointCloudError("PLY: the file is shorter than its header says.")
        arr = np.frombuffer(data, dtype=dt, count=n, offset=body_start)
        raw = {name: arr[name] for name, _ in props}
    else:
        raise PointCloudError(f"PLY: unknown format {fmt!r}.")
    return PointCloud(_canonical(raw), tuple(offset), "ply", {"ply_format": fmt})


def write_ply(pc: PointCloud) -> bytes:
    names = [c for c, _ in CANONICAL if c in pc.fields]
    dt = np.dtype([(c, dict(CANONICAL)[c]) for c in names])
    arr = np.empty(len(pc), dtype=dt)
    for c in names:
        arr[c] = pc.fields[c]
    types = {"<f4": "float", "<f8": "double", "<u2": "ushort", "u1": "uchar"}
    lines = ["ply", "format binary_little_endian 1.0", f"comment aita source {pc.source}"]
    if any(pc.offset):
        lines.append("comment aita offset {:.6f} {:.6f} {:.6f}".format(*pc.offset))
    lines.append(f"element vertex {len(pc)}")
    lines += [f"property {types[dict(CANONICAL)[c]]} {c}" for c in names]
    lines.append("end_header")
    return ("\n".join(lines) + "\n").encode() + arr.tobytes()


# ---------------------------------------------------------------------------
# PCD
# ---------------------------------------------------------------------------

def lzf_decompress(src: bytes, out_len: int) -> bytes:
    """LZF (liblzf), as used by PCD binary_compressed."""
    out = bytearray(out_len)
    i = o = 0
    n = len(src)
    while i < n:
        ctrl = src[i]
        i += 1
        if ctrl < 32:                                # literal run of ctrl + 1 bytes
            k = ctrl + 1
            out[o:o + k] = src[i:i + k]
            i += k
            o += k
        else:                                        # back reference
            length = ctrl >> 5
            ref = o - ((ctrl & 0x1F) << 8) - 1
            if length == 7:
                length += src[i]
                i += 1
            ref -= src[i]
            i += 1
            length += 2
            if ref < 0:
                raise PointCloudError("PCD: corrupt LZF data.")
            if ref + length <= o:                    # non-overlapping: slice copy
                out[o:o + length] = out[ref:ref + length]
            else:                                    # overlapping: byte by byte
                for k in range(length):
                    out[o + k] = out[ref + k]
            o += length
    if o != out_len:
        raise PointCloudError("PCD: LZF data does not match its declared size.")
    return bytes(out)


def read_pcd(data: bytes) -> PointCloud:
    m = re.search(rb"^DATA\s+(\w+)[^\n]*\n", data[:65536], re.M)
    if not m:
        raise PointCloudError("Not a PCD file (no DATA line).")
    header = data[:m.start()].decode("latin-1")
    kind, body = m.group(1).decode(), m.end()

    def field_list(key):
        mm = re.search(rf"^{key}\s+(.+)$", header, re.M)
        return mm.group(1).split() if mm else None

    names = field_list("FIELDS")
    sizes = [int(v) for v in field_list("SIZE") or []]
    types = field_list("TYPE") or []
    counts = [int(v) for v in field_list("COUNT") or ["1"] * len(names or [])]
    if not names or not (len(names) == len(sizes) == len(types) == len(counts)):
        raise PointCloudError("PCD: FIELDS, SIZE, TYPE and COUNT disagree.")
    pts = field_list("POINTS")
    n = int(pts[0]) if pts else int(field_list("WIDTH")[0]) * int(field_list("HEIGHT")[0])
    dt = np.dtype([(f"{nm}__{k}" if names.count(nm) > 1 else nm, "<" + {"F": "f", "U": "u", "I": "i"}[t] + str(s),
                    (c,) if c > 1 else ())
                   for k, (nm, s, t, c) in enumerate(zip(names, sizes, types, counts, strict=True))])
    if kind == "ascii":
        lines = data[body:].decode("latin-1").split("\n")
        rows = [ln for ln in lines if ln.strip()][:n]
        table = np.loadtxt(io.StringIO("\n".join(rows)), ndmin=2) if rows else np.zeros((0, sum(counts)))
        arr = np.zeros(len(table), dtype=dt)
        col = 0
        for nm in dt.names:
            c = dt[nm].shape[0] if dt[nm].shape else 1
            arr[nm] = table[:, col] if c == 1 else table[:, col:col + c]
            col += c
    elif kind == "binary":
        if len(data) - body < n * dt.itemsize:
            raise PointCloudError("PCD: the file is shorter than its header says.")
        arr = np.frombuffer(data, dtype=dt, count=n, offset=body)
    elif kind == "binary_compressed":
        comp, raw_len = struct.unpack_from("<II", data, body)
        raw = lzf_decompress(data[body + 8: body + 8 + comp], raw_len)
        arr = np.zeros(n, dtype=dt)
        pos = 0
        for nm in dt.names:  # column-major: all values of one field, then the next
            fdt = dt[nm]
            k = n * fdt.itemsize
            arr[nm] = np.frombuffer(raw, dtype=fdt.base, count=n * (fdt.shape[0] if fdt.shape else 1),
                                    offset=pos).reshape((n, *fdt.shape))
            pos += k
    else:
        raise PointCloudError(f"PCD: unknown DATA {kind!r}.")
    fields = {nm: arr[nm] for nm in dt.names if not dt[nm].shape}
    if "rgb" in fields or "rgba" in fields:
        packed = np.ascontiguousarray(fields.pop("rgb", None) if "rgb" in fields else fields.pop("rgba"))
        u = packed.view(np.uint32) if packed.dtype.itemsize == 4 else packed.astype(np.uint32)
        fields.update(red=((u >> 16) & 255).astype(np.uint8), green=((u >> 8) & 255).astype(np.uint8),
                      blue=(u & 255).astype(np.uint8))
    return PointCloud(_canonical(fields), source="pcd", meta={"pcd_data": kind})


# ---------------------------------------------------------------------------
# LAS / LAZ (laspy; LAZ through the lazrs backend)
# ---------------------------------------------------------------------------

def read_las(data: bytes, ext: str = "las") -> PointCloud:
    import laspy
    try:
        las = laspy.read(io.BytesIO(data))
    except Exception as e:  # noqa: BLE001  (laspy raises several types)
        raise PointCloudError(f"{ext.upper()}: {e}") from None
    h = las.header
    off = tuple(float(v) for v in h.offsets)
    fields = {"x": np.asarray(las.x) - off[0], "y": np.asarray(las.y) - off[1], "z": np.asarray(las.z) - off[2]}
    dims = set(las.point_format.dimension_names)
    for name in ("intensity", "gps_time", "red", "green", "blue", "classification"):
        if name in dims:
            fields[name] = np.asarray(las[name])
    meta = {"las_version": f"{h.version.major}.{h.version.minor}", "point_format": int(h.point_format.id),
            "scale": [float(v) for v in h.scales], "offset": list(off)}
    try:
        crs = h.parse_crs()
        if crs is not None:
            meta["crs"] = crs.to_string()
    except Exception:  # noqa: BLE001  (pyproj missing or no CRS VLR)
        pass
    return PointCloud(_canonical(fields), off, ext, meta)


def read_any(ext: str, data: bytes) -> PointCloud:
    if ext == "ply":
        return read_ply(data)
    if ext == "pcd":
        return read_pcd(data)
    if ext in ("las", "laz"):
        return read_las(data, ext)
    raise PointCloudError(f"Unknown point cloud format .{ext}.")


# ---------------------------------------------------------------------------
# Views and summary
# ---------------------------------------------------------------------------

_CMAP = np.array([[48, 18, 59], [70, 107, 227], [40, 187, 236], [50, 241, 152],
                  [164, 252, 60], [237, 208, 58], [251, 128, 34], [211, 47, 10], [122, 4, 3]], float)


def _colour(v: np.ndarray) -> np.ndarray:
    """0..1 -> RGB (a turbo-like ramp). NaN (empty pixels) maps to 0; callers paint those."""
    pos = np.clip(np.nan_to_num(v, nan=0.0), 0, 1) * (len(_CMAP) - 1)
    lo = np.floor(pos).astype(int).clip(0, len(_CMAP) - 2)
    f = (pos - lo)[..., None]
    return (_CMAP[lo] * (1 - f) + _CMAP[lo + 1] * f).astype(np.uint8)


def _robust(a: np.ndarray) -> tuple[float, float]:
    lo, hi = np.percentile(a, [0.5, 99.5]) if len(a) else (0.0, 1.0)
    return float(lo), float(hi if hi > lo else lo + 1e-6)


def _raster(u: np.ndarray, v: np.ndarray, value: np.ndarray, px: int, reduce: str) -> np.ndarray:
    """Project points to a px-wide image (aspect kept); returns RGB."""
    (u0, u1), (v0, v1) = _robust(u), _robust(v)
    scale = (px - 1) / max(u1 - u0, v1 - v0)
    w, h = round((u1 - u0) * scale) + 1, round((v1 - v0) * scale) + 1
    keep = (u >= u0) & (u <= u1) & (v >= v0) & (v <= v1)
    iu = np.clip(np.rint((u[keep] - u0) * scale).astype(int), 0, w - 1)
    iv = h - 1 - np.clip(np.rint((v[keep] - v0) * scale).astype(int), 0, h - 1)
    grid = np.full((h, w), np.nan)
    if reduce == "max":
        flat = np.full(h * w, -np.inf)
        np.maximum.at(flat, iv * w + iu, value[keep])
        grid = flat.reshape(h, w)
        grid[np.isinf(grid)] = np.nan
    else:  # density
        counts = np.bincount(iv * w + iu, minlength=h * w).reshape(h, w).astype(float)
        grid = np.where(counts > 0, np.log1p(counts), np.nan)
    lo, hi = (np.nanmin(grid), np.nanmax(grid)) if np.isfinite(grid).any() else (0.0, 1.0)
    img = _colour((grid - lo) / ((hi - lo) or 1))
    img[np.isnan(grid)] = 255
    return img


def _range_image(xyz: np.ndarray, cols: int = 1024) -> np.ndarray:
    r = np.linalg.norm(xyz, axis=1)
    ok = r > 0
    az = np.arctan2(xyz[ok, 1], xyz[ok, 0])
    el = np.arcsin(np.clip(xyz[ok, 2] / r[ok], -1, 1))
    e0, e1 = _robust(el)
    rows = max(32, min(256, int(cols * (e1 - e0) / (2 * np.pi)) + 1))
    c = ((az + np.pi) / (2 * np.pi) * (cols - 1)).astype(int)
    keep = (el >= e0) & (el <= e1)
    rr = (rows - 1 - ((el[keep] - e0) / (e1 - e0) * (rows - 1)).astype(int))
    flat = np.full(rows * cols, np.inf)
    np.minimum.at(flat, rr * cols + c[keep], r[ok][keep])
    grid = flat.reshape(rows, cols)
    lo, hi = _robust(r[ok])
    img = _colour(1 - (np.clip(grid, lo, hi) - lo) / (hi - lo))
    img[np.isinf(grid)] = 0
    return img


def sensor_centred(pc: PointCloud) -> bool:
    """True when the origin lies inside the cloud's horizontal extent (a scan from a sensor)."""
    (x0, x1), (y0, y1) = _robust(pc.fields["x"]), _robust(pc.fields["y"])
    return not any(pc.offset) and x0 < 0 < x1 and y0 < 0 < y1


def render_views(pc: PointCloud, px: int = 768) -> dict[str, bytes]:
    """PNG views: ``bev`` (top-down, colour = height), ``front`` (x-z density),
    and ``range`` (sensor-centred scans) or ``side`` (y-z density)."""
    from PIL import Image
    x, y, z = (pc.fields[c].astype(np.float64) for c in ("x", "y", "z"))
    views = {"bev": _raster(x, y, z, px, "max"), "front": _raster(x, z, z, px, "density")}
    if sensor_centred(pc):
        views["range"] = _range_image(pc.xyz)
    else:
        views["side"] = _raster(y, z, z, px, "density")
    out = {}
    for name, rgb in views.items():
        buf = io.BytesIO()
        Image.fromarray(rgb).save(buf, "PNG", optimize=True)
        out[name] = buf.getvalue()
    return out


def summary(pc: PointCloud, name: str = "") -> str:
    xyz = pc.xyz
    n = len(pc)
    lines = [f"Point cloud {name}".strip() + f": {n:,} points (source format {pc.source.upper()})."]
    lines.append("Fields: " + ", ".join(pc.fields) + ".")
    if n:
        lo, hi = xyz.min(axis=0), xyz.max(axis=0)
        ext = hi - lo
        lines.append("Bounds (m): " + "; ".join(f"{a} {lo[k]:.2f} to {hi[k]:.2f}" for k, a in enumerate("xyz"))
                     + f" (extent {ext[0]:.2f} x {ext[1]:.2f} x {ext[2]:.2f}).")
        if any(pc.offset):
            lines.append("Coordinates are relative to offset ({:.3f}, {:.3f}, {:.3f}).".format(*pc.offset))
        area = ext[0] * ext[1]
        if area > 0:
            lines.append(f"Density: about {n / area:.1f} points per square metre (top-down).")
        if sensor_centred(pc):
            r = np.linalg.norm(xyz, axis=1)
            lines.append(f"Range from the sensor: median {np.median(r):.2f} m, max {r.max():.2f} m.")
        if "intensity" in pc.fields:
            i = pc.fields["intensity"]
            lines.append(f"Intensity: min {i.min():.3g}, median {np.median(i):.3g}, max {i.max():.3g}.")
        if "classification" in pc.fields:
            cls, cnt = np.unique(pc.fields["classification"], return_counts=True)
            top = sorted(zip(cnt, cls, strict=True), reverse=True)[:6]
            lines.append("Classes: " + ", ".join(f"{int(c)} ({k:,})" for k, c in top) + ".")
    if pc.meta.get("crs"):
        lines.append(f"CRS: {pc.meta['crs'][:200]}.")
    views = "top-down (colour = height), front (x-z, density), " + (
        "range image (azimuth x elevation, colour = nearness)" if sensor_centred(pc) else "side (y-z, density)")
    lines.append(f"Attached views: {views}.")
    return "\n".join(lines)
