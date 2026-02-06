import base64
import os
from typing import Optional

from authlib.jose import JsonWebEncryption, JsonWebSignature, JoseError

JWE_ALG = "dir"
JWE_ENC = "A256GCM"
JWS_ALG = "RS256"

_jwe = JsonWebEncryption()
_jws = JsonWebSignature()
_config: Optional[dict] = None


class CryptoConfigError(RuntimeError):
    """Raised when required crypto configuration is missing or invalid."""


class CryptoOperationError(RuntimeError):
    """Raised when cryptographic operations fail (encrypt/sign/verify)."""


def _decode_symmetric_key(raw: str) -> bytes:
    raw = (raw or "").strip()
    errors = []
    # 1) Try base64url
    try:
        padded = raw + "=" * (-len(raw) % 4)
        key = base64.urlsafe_b64decode(padded)
        if len(key) == 32:
            return key
        errors.append(f"base64url-decoded length={len(key)}")
    except Exception as exc:
        errors.append(f"base64url error: {exc}")
    # 2) Try hex
    try:
        key = bytes.fromhex(raw)
        if len(key) == 32:
            return key
        errors.append(f"hex-decoded length={len(key)}")
    except Exception as exc:
        errors.append(f"hex error: {exc}")
    detail = "; ".join(errors)
    raise CryptoConfigError("DMP_JWE_KEY must be a 256-bit key (base64url or hex). " + detail)


def _load_config() -> dict:
    jwe_raw = os.getenv("DMP_JWE_KEY")
    if not jwe_raw:
        raise CryptoConfigError("Missing required env DMP_JWE_KEY (256-bit symmetric key for JWE).")
    jwe_key = _decode_symmetric_key(jwe_raw)

    jws_private = os.getenv("DMP_JWS_PRIVATE_KEY_PEM")
    if not jws_private:
        raise CryptoConfigError("Missing required env DMP_JWS_PRIVATE_KEY_PEM (PEM-encoded private key).")
    jws_public = os.getenv("DMP_JWS_PUBLIC_KEY_PEM")
    if not jws_public:
        raise CryptoConfigError("Missing required env DMP_JWS_PUBLIC_KEY_PEM (PEM-encoded public key).")

    return {
        "jwe_key": jwe_key,
        "jws_private": jws_private,
        "jws_public": jws_public,
        "kid": os.getenv("DMP_KEY_ID") or None,
    }


def ensure_keys_loaded() -> None:
    """Fail fast if required keys are missing or invalid."""
    global _config
    if _config is None:
        _config = _load_config()


def get_crypto_config() -> dict:
    ensure_keys_loaded()
    return _config  # type: ignore[return-value]


def canonical_json_bytes(data: dict) -> bytes:
    """Canonical JSON encoding for signing/encryption (stable ordering)."""
    import json

    return json.dumps(data, sort_keys=True, separators=(",", ":")).encode("utf-8")


def jwe_encrypt(payload: bytes) -> str:
    cfg = get_crypto_config()
    protected = {"alg": JWE_ALG, "enc": JWE_ENC}
    if cfg["kid"]:
        protected["kid"] = cfg["kid"]
    try:
        token = _jwe.serialize_compact(protected, payload, cfg["jwe_key"])
    except JoseError as exc:
        raise CryptoOperationError(f"Encryption failed: {exc}") from exc
    return token.decode("utf-8") if isinstance(token, (bytes, bytearray)) else token


def jwe_decrypt(token: bytes | str) -> bytes:
    cfg = get_crypto_config()
    try:
        data = _jwe.deserialize_compact(token, cfg["jwe_key"])
        payload = data.get("payload")
    except JoseError as exc:
        raise CryptoOperationError(f"Decryption failed: {exc}") from exc
    if payload is None:
        raise CryptoOperationError("Decryption failed: missing payload")
    return payload if isinstance(payload, (bytes, bytearray)) else payload.encode("utf-8")


def jws_sign(payload: bytes) -> str:
    cfg = get_crypto_config()
    protected = {"alg": JWS_ALG}
    if cfg["kid"]:
        protected["kid"] = cfg["kid"]
    try:
        token = _jws.serialize_compact(protected, payload, cfg["jws_private"])
    except JoseError as exc:
        raise CryptoOperationError(f"Signing failed: {exc}") from exc
    return token.decode("utf-8") if isinstance(token, (bytes, bytearray)) else token


def jws_verify(token: str) -> bytes:
    cfg = get_crypto_config()
    try:
        data = _jws.deserialize_compact(token, cfg["jws_public"])
        payload = data.get("payload")
    except JoseError as exc:
        raise CryptoOperationError(f"Signature verification failed: {exc}") from exc
    if payload is None:
        raise CryptoOperationError("Signature verification failed: missing payload")
    return payload if isinstance(payload, (bytes, bytearray)) else payload.encode("utf-8")


def jwe_headers() -> dict:
    cfg = get_crypto_config()
    headers = {"alg": JWE_ALG, "enc": JWE_ENC}
    if cfg["kid"]:
        headers["kid"] = cfg["kid"]
    return headers
