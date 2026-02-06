import json
import os
from typing import Iterable, Optional
from pymongo import MongoClient, ASCENDING
from app.crypto import (
    canonical_json_bytes,
    jwe_encrypt,
    jwe_decrypt,
    jwe_headers,
    CryptoOperationError,
)

MONGO_URI = os.getenv("MONGO_URI", "mongodb://localhost:27017")
USE_MOCK = MONGO_URI.startswith("mongomock://")

if USE_MOCK:
    import mongomock  # type: ignore

    _db = mongomock.MongoClient().medical_passport
else:
    _db = MongoClient(MONGO_URI).medical_passport

col = _db.resources

# Indexes for performance & idempotence
col.create_index([("patient", ASCENDING)])
col.create_index([("patient", ASCENDING), ("id", ASCENDING)], unique=True)
col.create_index([("patient", ASCENDING), ("resourceType", ASCENDING)])

MAX_BUNDLE_BYTES = 12 * 1024 * 1024  # stay below Mongo 16MB doc limit


def _encrypt_bundle(pid: str, bundle: dict) -> dict:
    plaintext = canonical_json_bytes(bundle)
    ciphertext = jwe_encrypt(plaintext)
    headers = jwe_headers()
    return {
        "patient": pid,
        "ciphertext": ciphertext,
        "enc": headers.get("enc"),
        "alg": headers.get("alg"),
        "kid": headers.get("kid"),
        "version": 1,
        "resourceCount": len(bundle.get("entry", [])),
        "resourceType": "Bundle",
    }


def _decrypt_bundle_doc(doc: dict) -> dict:
    try:
        payload = jwe_decrypt(doc["ciphertext"])
    except CryptoOperationError as exc:
        raise RuntimeError(f"Decryption failed for bundle {doc.get('patient')}: {exc}") from exc
    return json.loads(payload)


def _decrypt_document(doc: dict) -> dict:
    if "ciphertext" in doc:
        try:
            payload = jwe_decrypt(doc["ciphertext"])
        except CryptoOperationError as exc:
            raise RuntimeError(f"Decryption failed for resource {doc.get('id')}: {exc}") from exc
        return json.loads(payload)
    legacy = {k: v for k, v in doc.items() if k not in {"_id"}}
    return legacy


def upsert_resources(pid: str, bundle: dict) -> int:
    """
    Store one or more encrypted bundle chunks per patient. Legacy per-resource docs for the patient are removed.
    Returns the number of resources in the bundle.
    """
    if not isinstance(bundle, dict) or bundle.get("resourceType") != "Bundle":
        raise ValueError("Expected a FHIR Bundle for upsert_resources")
    col.delete_many({"patient": pid})
    entries = bundle.get("entry", []) or []

    # Chunk to avoid BSON 16MB limit
    parts: list[list[dict]] = []
    current: list[dict] = []
    for e in entries:
        current.append(e)
        test_bundle = {"resourceType": "Bundle", "type": bundle.get("type", "collection"), "entry": current}
        if len(canonical_json_bytes(test_bundle)) > MAX_BUNDLE_BYTES and len(current) > 1:
            current.pop()
            parts.append(current)
            current = [e]
    if current:
        parts.append(current)

    total = len(parts)
    for idx, chunk in enumerate(parts):
        chunk_bundle = {
            "resourceType": "Bundle",
            "type": bundle.get("type", "collection"),
            "entry": chunk,
        }
        doc = _encrypt_bundle(pid, chunk_bundle)
        doc["part"] = idx
        doc["totalParts"] = total
        doc["id"] = f"{pid}-part-{idx}"
        col.replace_one({"patient": pid, "part": idx}, doc, upsert=True)
    return len(entries)


def _legacy_bundle_from_resources(docs: list[dict], types: Optional[Iterable[str]]) -> dict:
    if types:
        allowed = set(types)
        docs = [d for d in docs if d.get("resourceType") in allowed]
    entries = [{"resource": _decrypt_document(d)} for d in docs]
    return {"resourceType": "Bundle", "type": "collection", "entry": entries}


def get_bundle(pid: str, types: Optional[Iterable[str]] = None) -> Optional[dict]:
    docs = list(col.find({"patient": pid}, {"_id": 0}))
    if not docs:
        return None
    # New format: encrypted bundle docs (possibly chunked)
    if docs and all("ciphertext" in d and d.get("resourceType") == "Bundle" for d in docs):
        # Sort by part if present to retain order
        docs.sort(key=lambda d: d.get("part", 0))
        entries: list[dict] = []
        bundle_type = "collection"
        for d in docs:
            b = _decrypt_bundle_doc(d)
            bundle_type = b.get("type", bundle_type)
            entries.extend(b.get("entry", []))
        if types:
            allowed = set(types)
            entries = [e for e in entries if e.get("resource", {}).get("resourceType") in allowed]
        return {"resourceType": "Bundle", "type": bundle_type, "entry": entries}
    # Legacy formats: per-resource docs (encrypted or plaintext)
    return _legacy_bundle_from_resources(docs, types)


def list_patients() -> list[str]:
    return sorted(col.distinct("patient"))


def add_resource(pid: str, resource: dict) -> None:
    """
    Encrypt and store a single FHIR resource for a patient.
    Upserts by (patient, id) to allow updates without re-uploading the bundle.
    """
    if not isinstance(resource, dict):
        raise ValueError("Resource must be a JSON object")
    if "id" not in resource or "resourceType" not in resource:
        raise ValueError("Resource must include id and resourceType")
    ciphertext = jwe_encrypt(canonical_json_bytes(resource))
    headers = jwe_headers()
    doc = {
        "patient": pid,
        "id": resource["id"],
        "resourceType": resource["resourceType"],
        "ciphertext": ciphertext,
        "enc": headers.get("enc"),
        "alg": headers.get("alg"),
        "kid": headers.get("kid"),
        "version": 1,
    }
    col.replace_one({"patient": pid, "id": resource["id"]}, doc, upsert=True)
