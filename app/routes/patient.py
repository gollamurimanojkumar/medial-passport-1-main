import json
from typing import Optional
from fastapi import APIRouter, Depends, HTTPException, UploadFile, Query
from fastapi.responses import Response
from app.db.patient_repo import get_bundle, upsert_resources, list_patients, add_resource
from app.security import require_scopes
from app.crypto import (
    jwe_encrypt,
    jwe_decrypt,
    jws_sign,
    jws_verify,
    canonical_json_bytes,
    CryptoOperationError,
)

try:
    from fhir.resources.bundle import Bundle as FHIRBundle  # type: ignore
    from pydantic.error_wrappers import ValidationError  # type: ignore

    _HAS_FHIR = True
except Exception:
    _HAS_FHIR = False

router = APIRouter()

@router.get("/patients")
def get_patients(_=Depends(require_scopes("patient/*.read", allow_anonymous=False))):
    return {"patients": list_patients()}

@router.get("/patients/{pid}/data")
def get_patient_data(
    pid: str,
    types: Optional[str] = Query(None, description="Comma-separated resourceTypes"),
    _claims = Depends(require_scopes("patient/*.read")),
):
    type_list = [t.strip() for t in types.split(",")] if types else None
    bundle = get_bundle(pid, type_list)
    if not bundle:
        raise HTTPException(status_code=404, detail="Not found")
    return bundle

@router.get("/patients/{pid}/export")
def export_passport(pid: str, _claims = Depends(require_scopes("patient/*.read"))):
    bundle = get_bundle(pid)
    if not bundle:
        raise HTTPException(status_code=404, detail="Not found")
    raw = canonical_json_bytes(bundle)
    signed = jws_sign(raw)
    enc = jwe_encrypt(signed.encode("utf-8"))
    headers = {
        "Content-Type": "application/jose",
        "Content-Disposition": f'attachment; filename="medical-passport-{pid}.jwe"',
    }
    return Response(enc.encode("utf-8"), headers=headers)


def _validate_bundle(bundle: dict):
    if _HAS_FHIR:
        try:
            validator = getattr(FHIRBundle, "model_validate", None) or FHIRBundle.parse_obj
            validator(bundle)
        except ValidationError as exc:
            raise HTTPException(status_code=400, detail=f"Invalid FHIR Bundle: {exc}")
    else:
        if not isinstance(bundle, dict) or bundle.get("resourceType") != "Bundle":
            raise HTTPException(status_code=400, detail="Invalid Bundle: resourceType must be 'Bundle'")
        entries = bundle.get("entry")
        if not isinstance(entries, list):
            raise HTTPException(status_code=400, detail="Invalid Bundle: entry must be a list")
    for entry in bundle.get("entry", []):
        res = entry.get("resource") if isinstance(entry, dict) else None
        if not res or not isinstance(res, dict):
            raise HTTPException(status_code=400, detail="Invalid entry: missing resource")
        if "id" not in res or "resourceType" not in res:
            raise HTTPException(status_code=400, detail="Invalid resource: missing id or resourceType")

@router.post("/patients/{pid}/import")
async def import_passport(pid: str, file: UploadFile, _claims = Depends(require_scopes("patient/*.write"))):
    raw = await file.read()
    bundle = None

    # Path 1: encrypted passport (preferred)
    try:
        signed_payload = jwe_decrypt(raw)
        try:
            payload = jws_verify(signed_payload.decode("utf-8"))
        except (UnicodeDecodeError, CryptoOperationError):
            raise HTTPException(status_code=400, detail="Signature verification failed: file tampered or wrong signer")
        try:
            bundle = json.loads(payload)
        except Exception:
            raise HTTPException(status_code=400, detail="Invalid JSON payload")
    except CryptoOperationError:
        # Path 2: allow raw Bundle JSON upload (will be encrypted at rest)
        try:
            bundle = json.loads(raw)
        except Exception:
            raise HTTPException(status_code=400, detail="Decryption failed and file is not valid JSON")

    _validate_bundle(bundle)
    n = upsert_resources(pid, bundle)
    return {"status": "ok", "imported": n}


@router.post("/patients/{pid}/resource")
async def add_patient_resource(
    pid: str,
    resource: dict,
    _claims = Depends(require_scopes("patient/*.write")),
):
    """
    Add or update a single FHIR resource for the patient without re-uploading the whole bundle.
    """
    if not isinstance(resource, dict) or "id" not in resource or "resourceType" not in resource:
        raise HTTPException(status_code=400, detail="Resource must include id and resourceType")
    add_resource(pid, resource)
    return {"status": "ok"}
