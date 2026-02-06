#!/usr/bin/env python
"""
Encrypt legacy plaintext FHIR resources at rest.

Usage:
  python scripts/migrate_encrypt_at_rest.py
"""
import json
from dotenv import load_dotenv

load_dotenv()

from app.crypto import ensure_keys_loaded  # noqa: E402
from app.db import patient_repo  # noqa: E402


def migrate() -> None:
    ensure_keys_loaded()
    col = patient_repo.col
    patients = col.distinct("patient")
    if not patients:
        print("No documents found.")
        return

    migrated = 0
    for pid in patients:
        docs = list(col.find({"patient": pid}))
        if docs and all("ciphertext" in d and d.get("resourceType") == "Bundle" for d in docs):
            continue  # already in new (possibly chunked) bundle format
        entries = []
        for doc in docs:
            if "ciphertext" in doc and "resourceType" not in doc:
                # already bundle doc; skip patient (shouldn't happen with len>1)
                entries = []
                break
            res = patient_repo._decrypt_document(doc)  # type: ignore[attr-defined]
            res.pop("patient", None)
            entries.append({"resource": res})
        if not entries:
            continue
        bundle = {"resourceType": "Bundle", "type": "collection", "entry": entries}
        col.delete_many({"patient": pid})
        # chunking handled by upsert_resources
        patient_repo.upsert_resources(pid, bundle)
        migrated += 1
    print(f"Migrated {migrated} patient bundle(s) to encrypted bundle format.")


if __name__ == "__main__":
    migrate()
