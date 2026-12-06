"""The tool's own RSA keys (ARCHITECTURE §7, §12).

Phase 5 only publishes them at ``/v2/lti/jwks``; phase 6 signs AGS/NRPS
client assertions and Deep Linking responses with the first one.

Source, in order:

* ``LTI_TOOL_PRIVATE_KEYS``: one or more PEM private keys, concatenated;
* ``LTI_TOOL_KEY_SECRET``: a Secret Manager version holding the same
  (``projects/{p}/secrets/{s}/versions/latest``).

The first key signs; every key is published, so rotation is: put the new
key first, keep the old one after it until platforms have refreshed their
copy of the JWKS, then drop it. A key's ``kid`` is its RFC 7638 thumbprint,
so it never changes for the same key.
"""

from __future__ import annotations

import base64
import hashlib
import json
import logging
import os
import re
from dataclasses import dataclass

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from jwt.algorithms import RSAAlgorithm

_PEM = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.+?-----END [A-Z ]*PRIVATE KEY-----", re.S)


@dataclass(frozen=True)
class ToolKey:
    kid: str
    private_key: rsa.RSAPrivateKey

    def public_jwk(self) -> dict:
        jwk = RSAAlgorithm.to_jwk(self.private_key.public_key(), as_dict=True)
        return {**jwk, "kid": self.kid, "alg": "RS256", "use": "sig"}


def thumbprint(public_key: rsa.RSAPublicKey) -> str:
    jwk = RSAAlgorithm.to_jwk(public_key, as_dict=True)
    canon = json.dumps({"e": jwk["e"], "kty": "RSA", "n": jwk["n"]}, separators=(",", ":"), sort_keys=True)
    return base64.urlsafe_b64encode(hashlib.sha256(canon.encode()).digest()).rstrip(b"=").decode()


def parse_keys(pem_text: str) -> list[ToolKey]:
    keys = []
    for block in _PEM.findall(pem_text or ""):
        key = serialization.load_pem_private_key(block.encode(), password=None)
        if not isinstance(key, rsa.RSAPrivateKey):
            raise ValueError("LTI tool keys must be RSA (LTI 1.3 requires RS256)")
        if key.key_size < 2048:
            raise ValueError("LTI tool keys must be at least 2048 bits")
        keys.append(ToolKey(thumbprint(key.public_key()), key))
    return keys


def _from_secret_manager(name: str) -> str:
    from google.cloud import secretmanager
    resp = secretmanager.SecretManagerServiceClient().access_secret_version(name=name)
    return resp.payload.data.decode()


_keys: list[ToolKey] | None = None


def tool_keys() -> list[ToolKey]:
    """Loaded once per process. Empty when none is configured (launches still
    work; phase 6 features that sign requests will refuse)."""
    global _keys
    if _keys is None:
        text = os.environ.get("LTI_TOOL_PRIVATE_KEYS", "")
        secret = os.environ.get("LTI_TOOL_KEY_SECRET", "")
        if not text and secret:
            try:
                text = _from_secret_manager(secret)
            except Exception as e:  # noqa: BLE001
                logging.error("LTI tool key secret %s could not be read: %s", secret, e)
        _keys = parse_keys(text)
        if not _keys:
            logging.warning("No LTI tool key configured (LTI_TOOL_PRIVATE_KEYS / LTI_TOOL_KEY_SECRET).")
    return _keys


def set_tool_keys(keys: list[ToolKey] | None) -> None:
    """Replace the loaded keys (tests; None reloads from the environment)."""
    global _keys
    _keys = keys


def signing_key() -> ToolKey | None:
    keys = tool_keys()
    return keys[0] if keys else None


def jwks() -> dict:
    return {"keys": [k.public_jwk() for k in tool_keys()]}
