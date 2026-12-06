"""Content-addressed blob store: direct uploads with verification, media
limits, instructor media at publish, and media in tutor turns (ARCHITECTURE §15.3-15.4)."""

import base64
import hashlib
import io
import struct

import pytest

from tests.v2.conftest import ADMIN, bearer, ndjson
from tests.v2.test_threads import AID, CH, PROF, STUD, STUD2, TA, md, notebook, open_thread
from tests.v2.test_threads import setup as _setup  # noqa: F401  (autouse: course + published assignment)
from tests.v2.test_workspace import WS, answer_cell, cell, student_nb, sync


def png(w=40, h=30, colour="red") -> bytes:
    from PIL import Image
    buf = io.BytesIO()
    Image.new("RGB", (w, h), colour).save(buf, "PNG")
    return buf.getvalue()


def mp4(seconds: float, timescale: int = 1000) -> bytes:
    """ftyp, mdat, then moov/mvhd at the end (as phones write it)."""
    def box(kind, body):
        return struct.pack(">I4s", 8 + len(body), kind) + body
    mvhd = box(b"mvhd", b"\x00\x00\x00\x00" + struct.pack(">IIII", 0, 0, timescale, int(seconds * timescale))
               + b"\x00" * 80)
    return box(b"ftyp", b"mp42\x00\x00\x00\x00mp42isom") + box(b"mdat", b"\x00" * 4000) + box(b"moov", mvhd)


PNG = png()
MP4 = mp4(300)
CHECK, BASE = f"/v2/courses/{CH}/blobs:check", f"/v2/courses/{CH}/blobs"


def sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def ply(points: int) -> bytes:
    return (f"ply\nformat binary_little_endian 1.0\nelement vertex {points}\n"
            "property float x\nproperty float y\nproperty float z\nend_header\n").encode() + b"\x00" * 120


def las(points: int, minor: int = 4) -> bytes:
    h = bytearray(375)
    h[:4] = b"LASF"
    h[24], h[25] = 1, minor
    struct.pack_into("<I", h, 107, points if points < 2 ** 32 else 0)
    struct.pack_into("<Q", h, 247, points)
    return bytes(h)


def pcd(points: int) -> bytes:
    return (f"# .PCD v0.7\nVERSION 0.7\nFIELDS x y z\nSIZE 4 4 4\nTYPE F F F\nCOUNT 1 1 1\n"
            f"WIDTH {points}\nHEIGHT 1\nPOINTS {points}\nDATA binary\n").encode()


def check(client, who=STUD, **file):
    r = client.post(CHECK, headers=bearer(who), json={"files": [file]})
    assert r.status_code == 200, r.text
    return r.json()["files"][0]


def upload(client, blobs, data, content_type="image/png", name="x.png", who=STUD, claimed=None):
    """check -> PUT -> complete, as a client does. Returns the complete response."""
    s = claimed or sha(data)
    f = check(client, who, sha256=s, size=len(data), content_type=content_type, name=name)
    if f["status"] != "upload":
        return f
    blobs.upload(f["upload"]["url"], data, f["upload"]["headers"]["Content-Type"])
    return client.post(f"{BASE}/{s}/complete", headers=bearer(who), json={"upload_id": f["upload_id"]})


# ---------------------------------------------------------------------------
# Upload, verification, deduplication
# ---------------------------------------------------------------------------

def test_upload_verify_and_deduplicate(client, blobs, fdb):
    r = upload(client, blobs, PNG)
    assert r.status_code == 200 and r.json()["status"] == "ready" and r.json()["kind"] == "image"
    final = f"iisc/{CH}/blobs/{sha(PNG)}"
    assert list(blobs.objects) == [final]  # staging copy removed
    assert fdb.docs[("courses", CH)]["storage_bytes"] == len(PNG)
    # The same file again, from anyone in the course: nothing to upload.
    again = check(client, STUD2, sha256=sha(PNG), size=len(PNG), content_type="image/png")
    assert again["status"] == "present" and "upload" not in again
    assert fdb.docs[("courses", CH, "blobs", sha(PNG))]["uploaders"] == [STUD, STUD2]
    assert fdb.docs[("courses", CH)]["storage_bytes"] == len(PNG)
    # A late /complete for an already verified blob just succeeds.
    r = client.post(f"{BASE}/{sha(PNG)}/complete", headers=bearer(STUD), json={"upload_id": "late-upload-1"})
    assert r.status_code == 200 and r.json()["status"] == "ready"


def test_upload_url_targets_a_pending_path(client):
    f = check(client, sha256=sha(PNG), size=len(PNG), content_type="image/png", name="a.png")
    assert f["status"] == "upload" and f"/_pending/iisc/{CH}/{sha(PNG)}/{f['upload_id']}" in f["upload"]["url"]
    assert f["upload"]["method"] == "PUT" and f["upload"]["headers"] == {"Content-Type": "image/png"}


def test_hash_mismatch_is_refused_and_discarded(client, blobs, fdb):
    victim = b"\x89PNG\r\n\x1a\n" + b"someone else's figure"
    r = upload(client, blobs, PNG, claimed=sha(victim))
    assert r.status_code == 422 and "do not match" in r.json()["detail"]
    assert blobs.objects == {} and fdb.docs[("courses", CH, "blobs", sha(victim))]["status"] == "pending"
    # The real owner can still upload it.
    assert upload(client, blobs, victim, who=STUD2).status_code == 200


def test_content_must_match_type(client, blobs):
    fake = b"MZ\x90\x00 not an image" * 4
    r = upload(client, blobs, fake)
    assert r.status_code == 415 and "does not match" in r.json()["detail"]
    assert blobs.objects == {}


def test_complete_without_upload(client):
    f = check(client, sha256=sha(PNG), size=len(PNG), content_type="image/png")
    r = client.post(f"{BASE}/{sha(PNG)}/complete", headers=bearer(STUD), json={"upload_id": f["upload_id"]})
    assert r.status_code == 409
    r = client.post(f"{BASE}/{'0' * 64}/complete", headers=bearer(STUD), json={"upload_id": f["upload_id"]})
    assert r.status_code == 404


@pytest.mark.parametrize("file,code,needle", [
    ({"content_type": "application/x-msdownload", "name": "a.exe"}, 415, "Unsupported"),
    ({"content_type": "image/png", "size": 11 * 1024 * 1024}, 413, "limit is 10 MB"),
    ({"content_type": "video/mp4", "size": 101 * 1024 * 1024}, 413, "limit is 100 MB"),
])
def test_check_rejections(client, file, code, needle):
    f = check(client, **{"sha256": "ab" * 32, "size": 100, **file})
    assert f["status"] == "rejected" and f["code"] == code and needle in f["error"]


def test_size_is_rechecked_on_the_actual_upload(client, blobs, fdb):
    big = b"\x89PNG\r\n\x1a\n" + b"\x00" * 2048
    fdb.seed(f"courses/{CH}", {**fdb.docs[("courses", CH)], "media_limits": {"image": {"max_mb": 0.001}}})
    assert upload(client, blobs, big)["status"] == "rejected"  # honest size: refused at check
    f = check(client, sha256=sha(big), size=10, content_type="image/png")  # lies about the size
    blobs.upload(f["upload"]["url"], big, "image/png")
    r = client.post(f"{BASE}/{sha(big)}/complete", headers=bearer(STUD), json={"upload_id": f["upload_id"]})
    assert r.status_code == 413 and blobs.objects == {}


def test_lidar_formats_and_point_limit(client, blobs, fdb):
    for data, name in [(ply(1000), "scan.ply"), (las(5000), "scan.las"), (las(7, minor=2), "s.laz"),
                       (pcd(42), "scan.pcd")]:
        r = upload(client, blobs, data, content_type="application/octet-stream", name=name)
        assert r.status_code == 200, (name, r.text)
        assert r.json()["kind"] == "lidar"
    infos = {d["name"]: d["info"] for p, d in fdb.docs.items() if p[:3] == ("courses", CH, "blobs")}
    assert infos == {"scan.ply": {"format": "ply", "points": 1000}, "scan.las": {"format": "las", "points": 5000},
                     "s.laz": {"format": "laz", "points": 7}, "scan.pcd": {"format": "pcd", "points": 42}}
    r = upload(client, blobs, ply(3_000_000), content_type="", name="big.ply")
    assert r.status_code == 413 and "3,000,000 points" in r.json()["detail"]
    r = upload(client, blobs, b"not a point cloud" * 10, content_type="", name="x.ply")
    assert r.status_code == 415


def test_course_storage_full(client, blobs, fdb):
    fdb.seed(f"courses/{CH}", {**fdb.docs[("courses", CH)], "storage_bytes": 5 * 1024 ** 3 - 10})
    f = check(client, sha256=sha(PNG), size=len(PNG), content_type="image/png")
    assert f["status"] == "rejected" and "storage is full" in f["error"]


# ---------------------------------------------------------------------------
# Reading blobs
# ---------------------------------------------------------------------------

def test_blob_visibility(client, blobs):
    upload(client, blobs, PNG)
    s = sha(PNG)
    r = client.get(f"{BASE}/{s}", headers=bearer(STUD))
    assert r.status_code == 200 and r.json()["download_url"].endswith(f"/blobs/{s}?get")
    assert client.get(f"{BASE}/{s}", headers=bearer(TA)).status_code == 200
    assert client.get(f"{BASE}/{s}", headers=bearer(STUD2)).status_code == 404  # not theirs
    assert client.get(f"{BASE}/{s}", headers=bearer("stranger@x.in")).status_code == 403
    # Pending blobs are invisible even to their uploader.
    check(client, sha256="cd" * 32, size=10, content_type="image/png")
    assert client.get(f"{BASE}/{'cd' * 32}", headers=bearer(STUD)).status_code == 404


# ---------------------------------------------------------------------------
# Media limits
# ---------------------------------------------------------------------------

def test_media_limits_layers(client, fdb):
    r = client.get(f"/v2/courses/{CH}/media-limits", headers=bearer(STUD))
    assert r.json()["limits"]["image"]["max_mb"] == 10 and r.json()["override"] is None
    fdb.seed("platform/config", {"media_limits": {"image": {"max_mb": 20}, "max_attachments_per_message": 2}})
    from v2 import cache
    cache.clear()
    assert client.get(f"/v2/courses/{CH}/media-limits", headers=bearer(STUD)).json()["limits"]["image"]["max_mb"] == 20
    body = {"media_limits": {"video": {"max_mb": 500, "max_seconds": 600}}}
    assert client.put(f"/v2/courses/{CH}/media-limits", headers=bearer(PROF), json=body).status_code == 403
    r = client.put(f"/v2/courses/{CH}/media-limits", headers=bearer(ADMIN), json=body)
    assert r.status_code == 200
    lim = client.get(f"/v2/courses/{CH}/media-limits", headers=bearer(STUD)).json()["limits"]
    assert (lim["video"]["max_mb"], lim["image"]["max_mb"], lim["video"]["model_fps"]) == (500, 20, 1)
    f = check(client, sha256="ab" * 32, size=200 * 1024 * 1024, content_type="video/mp4")
    assert f["status"] == "upload"
    bad = {"media_limits": {"video": {"max_mb": -1}}}
    assert client.put(f"/v2/courses/{CH}/media-limits", headers=bearer(ADMIN), json=bad).status_code == 422
    unknown = {"media_limits": {"hologram": {}}}
    assert client.put(f"/v2/courses/{CH}/media-limits", headers=bearer(ADMIN), json=unknown).status_code == 422
    assert client.put(f"/v2/courses/{CH}/media-limits", headers=bearer(ADMIN),
                      json={"media_limits": None}).json()["limits"]["video"]["max_mb"] == 100


# ---------------------------------------------------------------------------
# Instructor media at publish
# ---------------------------------------------------------------------------

def figure_notebook():
    src = notebook()
    fig = md("A robot arm:\n![](attachment:arm.png)")
    fig["attachments"] = {"arm.png": {"image/png": base64.b64encode(PNG).decode()}}
    src["cells"].insert(1, fig)
    src["cells"].insert(2, {"cell_type": "code", "metadata": {}, "execution_count": 1, "source": "show()",
                            "outputs": [{"output_type": "display_data", "metadata": {},
                                         "data": {"image/png": base64.b64encode(PNG).decode(),
                                                  "text/plain": "<Figure>"}}]})
    return src


def test_instructor_images_become_public_blobs(client, blobs, fdb):
    r = client.post(f"/v2/courses/{CH}/assignments", headers=bearer(PROF),
                    json={"assignment_id": "hw2", "notebook": figure_notebook(), "publish": True})
    assert r.status_code == 201, r.text
    s = sha(PNG)
    assert r.json()["media"] == {"_preamble": [s, s]}
    assert blobs.objects[f"iisc/{CH}/blobs/{s}"][0] == PNG
    meta = fdb.docs[("courses", CH, "blobs", s)]
    assert meta["public"] and meta["status"] == "ready" and meta["kind"] == "image"
    rel = fdb.docs[("courses", CH, "assignments", "hw2", "release", "current")]
    assert base64.b64encode(PNG).decode() not in str(rel)
    # Plain clients get the bytes back; smart clients get references.
    full = client.get(f"/v2/courses/{CH}/assignments/hw2/notebook", headers=bearer(STUD)).json()
    assert full["cells"][1]["attachments"]["arm.png"]["image/png"] == base64.b64encode(PNG).decode()
    refs = client.get(f"/v2/courses/{CH}/assignments/hw2/notebook", headers=bearer(STUD),
                      params={"inline": "false"}).json()
    assert refs["cells"][2]["outputs"][0]["data"]["application/vnd.aita.blob+json"]["sha256"] == s
    # Any student may fetch published media; re-publishing does not store it again.
    assert client.get(f"{BASE}/{s}", headers=bearer(STUD2)).status_code == 200
    client.post(f"/v2/courses/{CH}/assignments", headers=bearer(PROF),
                json={"assignment_id": "hw2", "notebook": figure_notebook(), "publish": True})
    assert fdb.docs[("courses", CH)]["storage_bytes"] == len(PNG)


def test_student_upload_of_instructor_image_becomes_public(client, blobs, fdb):
    upload(client, blobs, PNG)
    client.post(f"/v2/courses/{CH}/assignments", headers=bearer(PROF),
                json={"assignment_id": "hw2", "notebook": figure_notebook()})
    assert fdb.docs[("courses", CH, "blobs", sha(PNG))]["public"] is True


# ---------------------------------------------------------------------------
# Media in tutor turns
# ---------------------------------------------------------------------------

def test_attachments_reach_the_model_by_reference(client, blobs, llm, fdb):
    upload(client, blobs, PNG, name="my-arm.png")
    upload(client, blobs, MP4, content_type="video/mp4", name="run.mp4")
    tid = open_thread(client)
    r = client.post(f"/v2/threads/{tid}/messages", headers=bearer(STUD),
                    json={"message": "See my robot", "attachments": [sha(PNG), f"sha256:{sha(MP4)}"]})
    assert ndjson(r)[-1]["type"] == "done"
    msg = llm.stream_calls[0]["messages"][-1]
    assert {"file_data": {"file_uri": f"gs://test-bucket/iisc/{CH}/blobs/{sha(PNG)}",
                          "mime_type": "image/png"}} in msg.parts
    assert "{The student attached} image my-arm.png; video run.mp4 (300 s; the first 120 s are shown)" in msg.plain_text()
    assert msg.parts[-1] == {"file_data": {"file_uri": f"gs://test-bucket/iisc/{CH}/blobs/{sha(MP4)}",
                                           "mime_type": "video/mp4"},
                             "video_metadata": {"fps": 1.0, "end_offset": "120s"}, "media_resolution": "low"}
    turn = fdb.dump("threads", tid, "turns", "000001")
    assert [a["kind"] for a in turn["attachments"]] == ["image", "video"]


def test_attachment_refusals(client, blobs, llm):
    upload(client, blobs, PNG, who=STUD2)
    tid = open_thread(client)
    post = lambda att: client.post(f"/v2/threads/{tid}/messages", headers=bearer(STUD),  # noqa: E731
                                   json={"message": "hi", "attachments": att})
    assert post([sha(PNG)]).status_code == 404       # someone else's upload
    assert post(["zz"]).status_code == 422            # not a hash
    assert post([f"{i:064x}" for i in range(5)]).status_code == 422  # over the per-message limit
    assert llm.stream_calls == []


def test_workspace_output_images(client, blobs, llm, fdb):
    nbk = student_nb(client)
    dof = answer_cell(nbk, "dof")["id"]
    r = sync(client, base_rev=0, cells=[cell(dof, "plot()", "dof", cell_type="code", blobs=[sha(PNG)])])
    assert r.status_code == 422 and "Unknown blobs" in r.json()["detail"]
    upload(client, blobs, PNG)
    assert sync(client, base_rev=0, cells=[cell(dof, "plot()", "dof", cell_type="code",
                                                blobs=[sha(PNG)])]).json() == {"rev": 1}
    from aita_format import content_sha
    m = client.get(WS, headers=bearer(STUD)).json()
    assert m["cells"][dof]["sha256"] == content_sha("plot()", blobs=[sha(PNG)])
    tid = open_thread(client)
    ndjson(client.post(f"/v2/threads/{tid}/messages", headers=bearer(STUD), json={"message": "Look"}))
    parts = llm.stream_calls[0]["messages"][-1].parts
    assert parts[-1] == {"file_data": {"file_uri": f"gs://test-bucket/iisc/{CH}/blobs/{sha(PNG)}",
                                       "mime_type": "image/png"}}
    assert fdb.dump("threads", tid, "turns", "000001")["snapshot"]["blobs"] == [sha(PNG)]
    # Submissions keep the references.
    client.post(f"/v2/courses/{CH}/assignments/{AID}/submissions", headers=bearer(STUD),
                json={"from_workspace": True})
    assert fdb.dump("courses", CH, "assignments", AID, "submissions", STUD)["responses"]["dof"]["blobs"] == [sha(PNG)]


def test_staff_can_attach_any_course_blob(client, blobs, llm):
    upload(client, blobs, PNG)
    tid = open_thread(client, who=TA)
    r = client.post(f"/v2/threads/{tid}/messages", headers=bearer(TA),
                    json={"message": "Compare", "attachments": [sha(PNG)]})
    assert ndjson(r)[-1]["type"] == "done"


# ---------------------------------------------------------------------------
# Instructor figures in the stable (cacheable) prompt prefix (§15.5)
# ---------------------------------------------------------------------------

def test_question_figures_go_in_the_cacheable_prefix(client, blobs, llm, fdb):
    src = notebook()
    fig = md("Consider this robot:\n![](attachment:robot.png)")
    fig["attachments"] = {"robot.png": {"image/png": base64.b64encode(PNG).decode()}}
    src["cells"].insert(2, fig)  # after the dof prompt
    r = client.post(f"/v2/courses/{CH}/assignments", headers=bearer(PROF),
                    json={"assignment_id": AID, "notebook": src, "publish": True})
    assert r.json()["media"] == {"dof": [sha(PNG)]}
    t_dof, t_jac = open_thread(client), open_thread(client, qid="jac")
    ndjson(client.post(f"/v2/threads/{t_dof}/messages", headers=bearer(STUD), json={"message": "Help"}))
    call = llm.stream_calls[-1]
    uri = f"gs://test-bucket/iisc/{CH}/blobs/{sha(PNG)}"
    assert call["prefix"][0].parts == [{"text": "{The question's figures are}"},
                                       {"file_data": {"file_uri": uri, "mime_type": "image/png"}}]
    assert call["prefix"][1].role == "model"
    assert all("file_data" not in p for m in call["messages"] for p in m.parts)  # not per student
    ndjson(client.post(f"/v2/threads/{t_jac}/messages", headers=bearer(STUD), json={"message": "Help"}))
    assert llm.stream_calls[-1]["prefix"] == []  # jac has no figures


def test_context_cache_creation_is_billed_once(client, llm, fdb):
    tid = open_thread(client)
    llm.cache_event = {"name": "cachedContents/9", "created": True, "tokens": 9000, "model": "fake-tutor"}
    ndjson(client.post(f"/v2/threads/{tid}/messages", headers=bearer(STUD), json={"message": "Hi"}))
    llm.cache_event = {"name": "cachedContents/9", "created": False, "tokens": 9000, "model": "fake-tutor"}
    ndjson(client.post(f"/v2/threads/{tid}/messages", headers=bearer(STUD), json={"message": "Again"}))
    events = [d for p, d in fdb.docs.items() if p[0] == "usage_events" and d["purpose"] == "context_cache"]
    assert len(events) == 1 and events[0]["input_tokens"] == 9000 and events[0]["course_handle"] == CH
