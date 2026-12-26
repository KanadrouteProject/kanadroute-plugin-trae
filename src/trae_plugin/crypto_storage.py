"""TRAECN desktop `tc` AES-128-CBC decryptor, PKCE, and ECDSA P-256 DeviceProof helpers."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import secrets
import time
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives import hashes, padding, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

TC_HEADER_AES = bytes.fromhex("746305100000")
TC_HEADER_PRIVATE = bytes.fromhex("123920200203")
TC_SALT = bytes.fromhex(
    "4dd4c2e6b83162090e52b3c7a6733ba41cb2462b829ab58a196b39db57177524"
    "f49baf7f08e8d68d26a72e37c1a95a2f1f05a51892aef2949732b62a38aadd58"
)
_AUTH_KEY = "iCubeAuthInfo://icube.cloudide"
_DC_PREFIX = "iCubeAuthInfo://icube-dc:"


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64url_decode(data: str) -> bytes:
    return base64.urlsafe_b64decode(data + "=" * (-len(data) % 4))


def pkce_pair() -> tuple[str, str]:
    verifier = b64url(secrets.token_bytes(48))
    return verifier, b64url(hashlib.sha256(verifier.encode("ascii")).digest())


def generate_ec_keypair() -> tuple[str, str]:
    key = ec.generate_private_key(ec.SECP256R1())
    priv = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ).decode("ascii")
    pub = key.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("ascii")
    return priv, pub


def make_device_proof(
    client_id: str,
    refresh_token: str,
    private_key_pem: str,
    *,
    timestamp: int | None = None,
    nonce: str | None = None,
) -> dict[str, Any]:
    ts = int(time.time() if timestamp is None else timestamp)
    nc = nonce or secrets.token_hex(16)
    canonical = f"POST\n/trae/api/v3/oauth/ExchangeToken\n{client_id}\n{refresh_token}\n{ts}\n{nc}"
    key = serialization.load_pem_private_key(private_key_pem.encode("ascii"), password=None)
    if not isinstance(key, ec.EllipticCurvePrivateKey):
        raise ValueError("Stored key is not an EC private key")
    sig = key.sign(canonical.encode("utf-8"), ec.ECDSA(hashes.SHA256()))
    return {"Signature": base64.b64encode(sig).decode("ascii"), "Timestamp": ts, "Nonce": nc}


def jwt_claims(token: str) -> dict[str, Any]:
    parts = token.split(".")
    if len(parts) != 3:
        return {}
    try:
        return json.loads(b64url_decode(parts[1]).decode("utf-8"))
    except Exception:
        return {}


def is_personal_cn_identity(info: dict[str, Any]) -> bool:
    scope = str(info.get("scope") or info.get("Scope") or "").lower()
    if scope in ("saas", "enterprise"):
        return False
    if info.get("tenant_id") or info.get("enterprise_info"):
        return False
    if str(info.get("product_type") or "").lower() == "enterprise":
        return False
    return True


def decode_tc(value: str) -> str:
    raw = base64.b64decode(value, validate=False)
    if len(raw) < 6 or raw[:2] != b"tc":
        raise ValueError("Value does not carry the tc header")
    header = raw[:6]
    if header == TC_HEADER_PRIVATE:
        raise ValueError("Private tc payloads are not supported")
    if header != TC_HEADER_AES:
        raise ValueError("Unknown tc header version")
    if len(raw) < 38 + 16 or (len(raw) - 38) % 16 != 0:
        raise ValueError("Invalid tc ciphertext length")
    random_part, ct = raw[6:38], raw[38:]
    h1 = hashlib.sha512(random_part).digest()
    h2 = hashlib.sha512(h1 + TC_SALT).digest()
    dec = Cipher(algorithms.AES(h2[:16]), modes.CBC(h2[16:32])).decryptor()
    padded = dec.update(ct) + dec.finalize()
    unpadder = padding.PKCS7(128).unpadder()
    plain = unpadder.update(padded) + unpadder.finalize()
    if len(plain) < 64 or hashlib.sha512(plain[64:]).digest() != plain[:64]:
        raise ValueError("tc integrity check failed")
    return plain[64:].decode("utf-8")


def default_storage_paths() -> list[Path]:
    appdata = Path(os.environ.get("APPDATA", Path.home() / "AppData" / "Roaming"))
    return [
        appdata / "Trae CN" / "User" / "globalStorage" / "storage.json",
        appdata / "TRAE SOLO CN" / "User" / "globalStorage" / "storage.json",
        appdata / "Trae" / "User" / "globalStorage" / "storage.json",
    ]


def parse_desktop_storage_doc(doc: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(doc, dict):
        raise ValueError("storage.json must be a JSON object")
    raw_blob = doc.get(_AUTH_KEY)
    if not raw_blob:
        raise ValueError(f"Missing {_AUTH_KEY} in storage.json")
    if isinstance(raw_blob, str) and (raw_blob.startswith("tc") or raw_blob[:3] in ("dGM",)):
        blob = json.loads(decode_tc(raw_blob))
    elif isinstance(raw_blob, str):
        blob = json.loads(raw_blob)
    else:
        blob = raw_blob

    token = str(blob.get("token") or blob.get("accessToken") or blob.get("userJwt") or "")
    if not token:
        raise ValueError("Could not find token inside decrypted auth blob")
    device_id = ""
    for k in doc:
        if k.startswith(_DC_PREFIX):
            cand = k[len(_DC_PREFIX) :].strip()
            if re.fullmatch(r"\d{12,20}", cand):
                device_id = cand
                break
    machine_id = str(doc.get("telemetry.machineId") or secrets.token_hex(32))
    claims = jwt_claims(token)
    data = claims.get("data") if isinstance(claims.get("data"), dict) else {}
    uid = str(claims.get("user_id") or claims.get("uid") or data.get("user_id") or data.get("id") or "")
    exp = claims.get("exp")
    return {
        "access_token": token,
        "refresh_token": str(blob.get("refreshToken") or ""),
        "device_id": device_id or str(secrets.randbelow(9 * 10**14) + 10**14),
        "machine_id": machine_id,
        "uid": uid,
        "expires_at": int(exp * 1000) if isinstance(exp, (int, float)) else 0,
    }


def parse_desktop_storage(path: Path) -> dict[str, Any]:
    doc = json.loads(path.read_text(encoding="utf-8"))
    return parse_desktop_storage_doc(doc)
