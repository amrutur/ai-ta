"""Object storage for the content-addressed blob store (ARCHITECTURE §15.3).

Routes depend on :func:`get_blob_storage`; tests override it with
:class:`MemoryBlobStorage`. Paths are relative to the bucket:

    {org}/{course}/blobs/{sha256}                 verified content
    _pending/{org}/{course}/{sha256}/{upload_id}  direct uploads awaiting verification
                                                  (one lifecycle rule on "_pending/" clears abandoned ones)

Clients upload to a pending path with a signed URL; the server verifies the
bytes and copies them into place, so nobody can store content under a hash
it does not have.

GCS signing on Cloud Run uses the IAM signBlob API (the runtime service
account needs ``roles/iam.serviceAccountTokenCreator`` on itself), because
metadata-server credentials carry no private key.
"""

from __future__ import annotations

import asyncio
import datetime as dt
import functools
import hashlib
import os
from typing import Protocol


class BlobStorage(Protocol):
    async def upload_url(self, path: str, content_type: str, ttl_s: int) -> dict: ...
    async def download_url(self, path: str, ttl_s: int, filename: str | None = None) -> str: ...
    async def stat(self, path: str) -> dict | None: ...           # {"size", "content_type"}
    async def read(self, path: str, length: int | None = None, start: int = 0) -> bytes | None: ...
    async def sha256(self, path: str) -> str | None: ...
    async def put(self, path: str, data: bytes, content_type: str) -> None: ...
    async def copy(self, src: str, dst: str) -> None: ...
    async def delete(self, path: str) -> None: ...
    def uri(self, path: str) -> str: ...


def _expiry(ttl_s: int) -> dt.datetime:
    return dt.datetime.now(dt.UTC) + dt.timedelta(seconds=ttl_s)


class GCSBlobStorage:
    _CHUNK = 1 << 20

    def __init__(self, bucket: str, credentials=None, project: str | None = None, sign_as: str | None = None):
        """*credentials*/*sign_as* are for tools (e.g. a user token signing as a service account)."""
        from google.cloud import storage
        self.bucket_name = bucket
        self._creds, self._sign_as = credentials, sign_as
        self._client = storage.Client(credentials=credentials, project=project) if credentials else storage.Client()
        self._bucket = self._client.bucket(bucket)

    def _signing(self) -> dict:
        """Service-account key credentials sign locally; others go through IAM signBlob."""
        import google.auth
        from google.auth.transport.requests import Request
        if self._sign_as and self._creds is not None:
            return {"service_account_email": self._sign_as, "access_token": self._creds.token}
        creds, _ = google.auth.default(scopes=["https://www.googleapis.com/auth/cloud-platform"])
        if hasattr(creds, "sign_bytes") and getattr(creds, "signer", None) is not None:
            return {"credentials": creds}
        creds.refresh(Request())
        return {"service_account_email": creds.service_account_email, "access_token": creds.token}

    async def upload_url(self, path: str, content_type: str, ttl_s: int) -> dict:
        def sign():
            return self._bucket.blob(path).generate_signed_url(
                version="v4", method="PUT", expiration=dt.timedelta(seconds=ttl_s),
                content_type=content_type, **self._signing())
        url = await asyncio.to_thread(sign)
        return {"url": url, "method": "PUT", "headers": {"Content-Type": content_type},
                "expires_at": _expiry(ttl_s).isoformat()}

    async def download_url(self, path: str, ttl_s: int, filename: str | None = None) -> str:
        def sign():
            kw = {"response_disposition": f'inline; filename="{filename}"'} if filename else {}
            return self._bucket.blob(path).generate_signed_url(
                version="v4", method="GET", expiration=dt.timedelta(seconds=ttl_s), **kw, **self._signing())
        return await asyncio.to_thread(sign)

    async def stat(self, path: str) -> dict | None:
        b = await asyncio.to_thread(self._bucket.get_blob, path)
        return None if b is None else {"size": int(b.size or 0), "content_type": b.content_type or ""}

    async def read(self, path: str, length: int | None = None, start: int = 0) -> bytes | None:
        from google.api_core.exceptions import NotFound
        if length == 0:
            return b""
        try:
            end = None if length is None else start + length - 1
            return await asyncio.to_thread(self._bucket.blob(path).download_as_bytes, start=start, end=end)
        except NotFound:
            return None

    async def sha256(self, path: str) -> str | None:
        from google.api_core.exceptions import NotFound

        def digest():
            h = hashlib.sha256()
            with self._bucket.blob(path).open("rb", chunk_size=self._CHUNK) as f:
                while chunk := f.read(self._CHUNK):
                    h.update(chunk)
            return h.hexdigest()
        try:
            return await asyncio.to_thread(digest)
        except NotFound:
            return None

    async def put(self, path: str, data: bytes, content_type: str) -> None:
        await asyncio.to_thread(self._bucket.blob(path).upload_from_string, data, content_type=content_type)

    async def copy(self, src: str, dst: str) -> None:
        await asyncio.to_thread(self._bucket.copy_blob, self._bucket.blob(src), self._bucket, dst)

    async def delete(self, path: str) -> None:
        from google.api_core.exceptions import NotFound
        try:
            await asyncio.to_thread(self._bucket.blob(path).delete)
        except NotFound:
            pass

    def uri(self, path: str) -> str:
        return f"gs://{self.bucket_name}/{path}"


class MemoryBlobStorage:
    """In-memory storage for tests and local runs without GCS."""

    def __init__(self, bucket: str = "test-bucket"):
        self.bucket_name = bucket
        self.objects: dict[str, tuple[bytes, str]] = {}
        self.reads = 0

    async def upload_url(self, path: str, content_type: str, ttl_s: int) -> dict:
        return {"url": f"memory://{self.bucket_name}/{path}", "method": "PUT",
                "headers": {"Content-Type": content_type}, "expires_at": _expiry(ttl_s).isoformat()}

    async def download_url(self, path: str, ttl_s: int, filename: str | None = None) -> str:
        return f"memory://{self.bucket_name}/{path}?get"

    def upload(self, url: str, data: bytes, content_type: str = "application/octet-stream") -> None:
        """What a client does with an upload URL."""
        self.objects[url.split(f"memory://{self.bucket_name}/", 1)[1]] = (data, content_type)

    async def stat(self, path: str) -> dict | None:
        o = self.objects.get(path)
        return None if o is None else {"size": len(o[0]), "content_type": o[1]}

    async def read(self, path: str, length: int | None = None, start: int = 0) -> bytes | None:
        self.reads += 1
        o = self.objects.get(path)
        return None if o is None else (o[0][start:] if length is None else o[0][start:start + length])

    async def sha256(self, path: str) -> str | None:
        o = self.objects.get(path)
        return None if o is None else hashlib.sha256(o[0]).hexdigest()

    async def put(self, path: str, data: bytes, content_type: str) -> None:
        self.objects[path] = (data, content_type)

    async def copy(self, src: str, dst: str) -> None:
        self.objects[dst] = self.objects[src]

    async def delete(self, path: str) -> None:
        self.objects.pop(path, None)

    def uri(self, path: str) -> str:
        return f"gs://{self.bucket_name}/{path}"


def bucket_name() -> str:
    explicit = os.environ.get("AITA_BLOB_BUCKET")
    if explicit:
        return explicit
    import config
    return config.bucket_name


@functools.lru_cache(maxsize=1)
def _gcs() -> GCSBlobStorage:
    return GCSBlobStorage(bucket_name())


def get_blob_storage() -> BlobStorage:
    return _gcs()
