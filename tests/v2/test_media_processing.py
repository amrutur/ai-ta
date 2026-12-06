"""Media processor through the API: images, LiDAR, audio/video durations,
failures, reprocessing, and what the model is shown (ARCHITECTURE §15.3)."""

import io
import wave

import numpy as np

from tests.v2.conftest import bearer, ndjson
from tests.v2.test_blobs import BASE, CH, PROF, STUD, TA, mp4, png, sha, upload
from tests.v2.test_pointcloud import las_bytes, pcd_bytes, scan
from tests.v2.test_threads import open_thread
from tests.v2.test_threads import setup as _setup  # noqa: F401  (autouse: course + published assignment)
from v2 import pointcloud


def meta(fdb, data):
    return fdb.docs[("courses", CH, "blobs", sha(data))]


def wav(seconds: float, rate=8000) -> bytes:
    buf = io.BytesIO()
    with wave.open(buf, "wb") as w:
        w.setnchannels(1)
        w.setsampwidth(2)
        w.setframerate(rate)
        w.writeframes(b"\x00\x00" * int(rate * seconds))
    return buf.getvalue()


def gif() -> bytes:
    from PIL import Image
    buf = io.BytesIO()
    Image.new("P", (30, 20), 3).save(buf, "GIF")
    return buf.getvalue()


# ---------------------------------------------------------------------------
# Images
# ---------------------------------------------------------------------------

def test_large_image_is_resized_for_the_model(client, blobs, fdb):
    from PIL import Image
    big = png(3000, 1000, "green")
    r = upload(client, blobs, big)
    assert r.json()["status"] == "ready" and r.json()["info"]["width"] == 3000
    m = meta(fdb, big)
    d = m["derived"]["model"][0]
    assert d["path"] == f"iisc/{CH}/derived/{sha(big)}/model.png"
    assert Image.open(io.BytesIO(blobs.objects[d["path"]][0])).size == (2048, 683)
    assert blobs.objects[f"iisc/{CH}/blobs/{sha(big)}"][0] == big  # the original is kept


def test_small_image_is_used_as_is_and_gif_is_converted(client, blobs, fdb):
    small = png()
    upload(client, blobs, small)
    assert meta(fdb, small)["derived"] == {"model": []}
    g = gif()
    r = upload(client, blobs, g, content_type="image/gif", name="anim.gif")
    assert r.json()["status"] == "ready"
    assert meta(fdb, g)["derived"]["model"][0]["mime"] == "image/png"  # Gemini does not read GIF


# ---------------------------------------------------------------------------
# LiDAR
# ---------------------------------------------------------------------------

def test_pcd_upload_becomes_canonical_ply_with_views(client, blobs, fdb):
    x, y, z, i = scan(1200)
    data = pcd_bytes(x, y, z, i, "binary_compressed")
    r = upload(client, blobs, data, content_type="application/octet-stream", name="lab.pcd")
    assert r.status_code == 200 and r.json()["status"] == "ready", r.text
    m = meta(fdb, data)
    ply = pointcloud.read_ply(blobs.objects[m["derived"]["canonical"]][0])
    assert len(ply) == 1200
    np.testing.assert_allclose(ply.fields["x"], x, rtol=1e-6)
    assert [v["name"] for v in m["derived"]["model"]] == ["bev.png", "front.png", "range.png"]
    assert m["derived"]["summary"].startswith("Point cloud lab.pcd: 1,200 points")
    assert m["info"]["points"] == 1200 and m["info"]["fields"] == ["x", "y", "z", "intensity"]
    # Clients can fetch the canonical file and the views.
    g = client.get(f"{BASE}/{sha(data)}", headers=bearer(STUD)).json()
    assert set(g["derived"]) == {"bev.png", "front.png", "range.png", "canonical.ply"}
    assert g["summary"] == m["derived"]["summary"]


def test_las_upload_keeps_points_and_georeference(client, blobs, fdb):
    n = 900
    rng = np.random.default_rng(1)
    x, y, z = 500000 + rng.uniform(0, 50, n), 4100000 + rng.uniform(0, 50, n), rng.uniform(5, 9, n)
    data = las_bytes(x, y, z, compress=True)
    r = upload(client, blobs, data, content_type="application/octet-stream", name="field.laz")
    assert r.json()["status"] == "ready", r.text
    m = meta(fdb, data)
    ply = pointcloud.read_ply(blobs.objects[m["derived"]["canonical"]][0])
    assert len(ply) == n and ply.offset == (500000.0, 4100000.0, 0.0)
    np.testing.assert_allclose(ply.fields["x"] + ply.offset[0], x, atol=0.0011)
    assert m["info"]["offset"] == [500000.0, 4100000.0, 0.0] and m["info"]["las_version"] == "1.4"
    assert [v["name"] for v in m["derived"]["model"]] == ["bev.png", "front.png", "side.png"]


def test_lidar_reaches_the_model_as_views_and_summary(client, blobs, llm):
    x, y, z, i = scan(500)
    data = pcd_bytes(x, y, z, i)
    upload(client, blobs, data, content_type="", name="scan.pcd")
    tid = open_thread(client)
    r = client.post(f"/v2/threads/{tid}/messages", headers=bearer(STUD),
                    json={"message": "Why is the ground noisy?", "attachments": [sha(data)]})
    assert ndjson(r)[-1]["type"] == "done"
    parts = llm.stream_calls[0]["messages"][-1].parts
    assert "{The student attached} lidar scan.pcd (shown as rendered views and a summary)" in parts[0]["text"]
    assert parts[1]["text"].startswith("Point cloud scan.pcd: 500 points")
    uris = [p["file_data"]["file_uri"] for p in parts[2:]]
    assert [u.rsplit("/", 1)[1] for u in uris] == ["bev.png", "front.png", "range.png"]


def test_corrupt_point_cloud_is_stored_but_marked_failed(client, blobs, fdb, llm):
    bad = b"ply\nformat binary_little_endian 1.0\nelement vertex 1000\nproperty float x\nend_header\n" + b"\x00" * 40
    r = upload(client, blobs, bad, content_type="", name="broken.ply")
    assert r.status_code == 200 and r.json()["status"] == "failed" and "shorter" in r.json()["error"]
    tid = open_thread(client)
    ndjson(client.post(f"/v2/threads/{tid}/messages", headers=bearer(STUD),
                       json={"message": "?", "attachments": [sha(bad)]}))
    msg = llm.stream_calls[0]["messages"][-1]
    assert "lidar broken.ply (could not be processed: PointCloudError" in msg.plain_text()
    assert len(msg.parts) == 1


# ---------------------------------------------------------------------------
# Audio and video
# ---------------------------------------------------------------------------

def test_audio_duration_limits(client, blobs, fdb):
    ok = wav(5)
    r = upload(client, blobs, ok, content_type="audio/wav", name="note.wav")
    assert r.json()["status"] == "ready" and r.json()["info"]["duration_s"] == 5.0
    long = wav(601, rate=100)
    r = upload(client, blobs, long, content_type="audio/wav", name="lecture.wav")
    assert r.status_code == 413 and "601 s long" in r.json()["detail"]
    assert f"iisc/{CH}/blobs/{sha(long)}" not in blobs.objects
    junk = b"RIFF\x00\x00\x00\x00WAVEjunk" * 8
    r = upload(client, blobs, junk, content_type="audio/wav", name="x.wav")
    assert r.status_code == 415 and "duration" in r.json()["detail"]


def test_video_is_clipped_not_refused(client, blobs, fdb, llm):
    short, long = mp4(30), mp4(600)
    for v in (short, long):
        assert upload(client, blobs, v, content_type="video/mp4", name="v.mp4").json()["status"] == "ready"
    assert meta(fdb, long)["info"]["duration_s"] == 600.0
    tid = open_thread(client)
    ndjson(client.post(f"/v2/threads/{tid}/messages", headers=bearer(STUD),
                       json={"message": "?", "attachments": [sha(short), sha(long)]}))
    msg = llm.stream_calls[0]["messages"][-1]
    assert "video v.mp4 (30 s); video v.mp4 (10 min; the first 120 s are shown)" in msg.plain_text()
    assert msg.parts[1]["video_metadata"] == {"fps": 1.0}
    assert msg.parts[2]["video_metadata"] == {"fps": 1.0, "end_offset": "120s"}


def test_per_course_video_settings_reach_the_model(client, blobs, fdb, llm):
    fdb.seed(f"courses/{CH}", {**fdb.docs[("courses", CH)],
                               "media_limits": {"video": {"max_seconds": 600, "model_fps": 0.5,
                                                          "model_resolution": "medium"}}})
    v = mp4(300)
    upload(client, blobs, v, content_type="video/mp4", name="lab.mp4")
    tid = open_thread(client)
    ndjson(client.post(f"/v2/threads/{tid}/messages", headers=bearer(STUD),
                       json={"message": "?", "attachments": [sha(v)]}))
    part = llm.stream_calls[0]["messages"][-1].parts[-1]
    assert part["video_metadata"] == {"fps": 0.5} and part["media_resolution"] == "medium"


# ---------------------------------------------------------------------------
# Reprocessing and publish
# ---------------------------------------------------------------------------

def test_reprocess_is_staff_only_and_recovers(client, blobs, fdb):
    big = png(2500, 500)
    upload(client, blobs, big)
    fdb.docs[("courses", CH, "blobs", sha(big))].update(status="failed", error="boom", derived=None)
    assert client.post(f"{BASE}/{sha(big)}/process", headers=bearer(STUD)).status_code == 403
    r = client.post(f"{BASE}/{sha(big)}/process", headers=bearer(TA))
    assert r.json()["status"] == "ready" and r.json()["error"] is None
    assert meta(fdb, big)["derived"]["model"][0]["name"] == "model.png"
    assert client.post(f"{BASE}/{'0' * 64}/process", headers=bearer(TA)).status_code == 404


def test_instructor_images_are_processed_at_publish(client, blobs, fdb):
    import base64

    from tests.v2.test_threads import md, notebook
    big = png(2400, 1200, "blue")
    src = notebook()
    fig = md("![](attachment:big.png)")
    fig["attachments"] = {"big.png": {"image/png": base64.b64encode(big).decode()}}
    src["cells"].insert(1, fig)
    r = client.post(f"/v2/courses/{CH}/assignments", headers=bearer(PROF),
                    json={"assignment_id": "hw3", "notebook": src})
    assert r.status_code == 201
    m = meta(fdb, big)
    assert m["status"] == "ready" and m["info"]["model_width"] == 2048 and m["public"]
