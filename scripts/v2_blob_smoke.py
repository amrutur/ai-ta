"""Live smoke test of the v2 blob store against Cloud Storage and Vertex (not run in CI).

    GOOGLE_CLOUD_PROJECT=ai-ta-486602 AITA_BLOB_BUCKET=<bucket> python scripts/v2_blob_smoke.py

Writes a small PNG under ``_smoke/{uuid}/`` in the bucket and deletes everything it
wrote. Checks, each reported separately:

1. put / stat / ranged read / streamed sha256 / copy / delete with the server's credentials;
2. a signed PUT URL (what clients upload to) and a signed GET URL;
3. Vertex reading the image straight from the bucket as a ``file_data`` part;
4. (with ffmpeg) a 20 s video, red then blue: its duration read from the bucket
   with ranged reads, and Vertex shown only the first 8 s at low resolution
   (``video_metadata.end_offset``), which must answer "red".

Signing needs a service-account identity: on Cloud Run the runtime account
(with ``roles/iam.serviceAccountTokenCreator`` on itself). Locally, pass a user
token and the account to sign as (the user needs signBlob on it)::

    python scripts/v2_blob_smoke.py --token "$(gcloud auth print-access-token)" \
        --sign-as 326056429620-compute@developer.gserviceaccount.com
"""

import argparse
import asyncio
import hashlib
import io
import os
import sys
import uuid

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from v2 import avinfo  # noqa: E402
from v2.blobstore import GCSBlobStorage, bucket_name  # noqa: E402


def red_then_blue_mp4() -> bytes | None:
    import shutil
    import subprocess
    import tempfile
    ff = shutil.which("ffmpeg")
    if not ff:
        return None
    with tempfile.TemporaryDirectory() as d:
        out = os.path.join(d, "v.mp4")
        subprocess.run([ff, "-y", "-loglevel", "error", "-f", "lavfi", "-i", "color=red:s=160x120:d=10:r=5",
                        "-f", "lavfi", "-i", "color=blue:s=160x120:d=10:r=5", "-filter_complex",
                        "[0:v][1:v]concat=n=2:v=1[v]", "-map", "[v]", "-pix_fmt", "yuv420p", out], check=True)
        with open(out, "rb") as f:
            return f.read()


def png() -> bytes:
    from PIL import Image, ImageDraw
    im = Image.new("RGB", (160, 96), "white")
    d = ImageDraw.Draw(im)
    d.rectangle([20, 20, 70, 76], fill="red")
    d.ellipse([90, 20, 146, 76], fill="blue")
    buf = io.BytesIO()
    im.save(buf, "PNG")
    return buf.getvalue()


def step(name, ok, detail=""):
    print(f"[{'ok' if ok else 'FAIL'}] {name}{': ' + detail if detail else ''}")
    return ok


async def main(bucket: str, skip_model: bool, token: str | None, sign_as: str | None) -> int:
    import httpx
    creds = None
    if token:
        from google.oauth2.credentials import Credentials
        creds = Credentials(token)
        if not skip_model:
            from google import genai

            import model_registry
            model_registry._genai_client = genai.Client(
                vertexai=True, project=os.environ["GOOGLE_CLOUD_PROJECT"], location="global", credentials=creds)
    s = GCSBlobStorage(bucket, credentials=creds, project=os.environ.get("GOOGLE_CLOUD_PROJECT"), sign_as=sign_as)
    data, base = png(), f"_smoke/{uuid.uuid4().hex}"
    digest = hashlib.sha256(data).hexdigest()
    a, b, c, v = f"{base}/a.png", f"{base}/blobs/{digest}", f"{base}/signed.png", f"{base}/v.mp4"
    video = red_then_blue_mp4()
    failures = 0
    try:
        await s.put(a, data, "image/png")
        st = await s.stat(a)
        head = await s.read(a, 8)
        failures += not step("put/stat/read", st == {"size": len(data), "content_type": "image/png"}
                             and head == data[:8], f"{st}")
        failures += not step("streamed sha256", await s.sha256(a) == digest)
        await s.copy(a, b)
        failures += not step("copy", (await s.stat(b) or {}).get("size") == len(data))
        failures += not step("missing object", await s.stat(f"{base}/nope") is None and await s.sha256(f"{base}/nope") is None)

        try:
            up = await s.upload_url(c, "image/png", 300)
            async with httpx.AsyncClient(timeout=30) as http:
                r = await http.put(up["url"], content=data, headers=up["headers"])
                ok = r.status_code == 200 and await s.sha256(c) == digest
                failures += not step("signed PUT", ok, f"HTTP {r.status_code} {r.text[:200] if not ok else ''}")
                g = await http.get(await s.download_url(b, 300, "fig.png"))
                failures += not step("signed GET", g.status_code == 200 and g.content == data, f"HTTP {g.status_code}")
        except Exception as e:  # noqa: BLE001
            failures += not step("signed URLs", False, f"{type(e).__name__}: {e}"[:300])

        if video is not None:
            await s.put(v, video, "video/mp4")

            async def read(start, length):
                return await s.read(v, length, start) or b""
            seconds = await avinfo.duration("video/mp4", read, len(video))
            failures += not step("video duration via ranged reads", seconds is not None and abs(seconds - 20) < 0.5,
                                 f"{seconds}")

        if not skip_model:
            os.environ.setdefault("GOOGLE_GENAI_USE_VERTEXAI", "true")
            os.environ.setdefault("GOOGLE_CLOUD_LOCATION", "global")
            from v2.llm import GenaiLLM, Message
            try:
                msg = Message("user", [{"text": "What two shapes are in this image, and what colours? One line."},
                                       {"file_data": {"file_uri": s.uri(b), "mime_type": "image/png"}}])
                out = await GenaiLLM().generate("utility", "Answer briefly.", [msg])
                text = out.text.lower()
                failures += not step("Vertex reads gs:// image", "red" in text and "blue" in text,
                                     f"{out.model}: {out.text.strip()[:120]}")
            except Exception as e:  # noqa: BLE001
                failures += not step("Vertex reads gs:// image", False, f"{type(e).__name__}: {e}"[:300])
            if video is not None:
                try:
                    msg = Message("user", [
                        {"text": "What colour fills the screen in this video? One word."},
                        {"file_data": {"file_uri": s.uri(v), "mime_type": "video/mp4"},
                         "video_metadata": {"fps": 1, "end_offset": "8s"}, "media_resolution": "low"}])
                    out = await GenaiLLM().generate("utility", "Answer briefly.", [msg])
                    text = out.text.lower()
                    failures += not step("Vertex video clipped to 8 s at low resolution",
                                         "red" in text and "blue" not in text,
                                         f"{out.model}: {out.text.strip()[:80]} usage={out.usage}")
                except Exception as e:  # noqa: BLE001
                    failures += not step("Vertex video", False, f"{type(e).__name__}: {e}"[:300])
    finally:
        for p in (a, b, c, v):
            await s.delete(p)
    print(f"cleaned up gs://{bucket}/{base}/")
    return 1 if failures else 0


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--bucket", default=None)
    ap.add_argument("--skip-model", action="store_true")
    ap.add_argument("--token", default=None, help="OAuth access token (gcloud auth print-access-token)")
    ap.add_argument("--sign-as", default=None, help="service account to sign URLs as (with --token)")
    args = ap.parse_args()
    sys.exit(asyncio.run(main(args.bucket or bucket_name(), args.skip_model, args.token, args.sign_as)))
