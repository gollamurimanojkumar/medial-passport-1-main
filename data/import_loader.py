import os, json
from app.db.patient_repo import upsert_resources

DATA_DIR = os.path.join(os.path.dirname(__file__), "raw_fhir")

def _find_patient_id(bundle: dict) -> str:
    for e in bundle.get("entry", []):
        r = e.get("resource", {})
        if r.get("resourceType") == "Patient":
            return r["id"]
    # Fallback: accept top-level id if present
    return bundle.get("id") or "UNKNOWN"

def load_all() -> list[str]:
    loaded = []
    for fn in os.listdir(DATA_DIR):
        if not fn.endswith(".json"):
            continue
        path = os.path.join(DATA_DIR, fn)
        with open(path, "r", encoding="utf-8") as f:
            bundle = json.load(f)
        pid = _find_patient_id(bundle)
        count = upsert_resources(pid, bundle)
        loaded.append(pid)
        print(f"Loaded {count:4d} resources for patient: {pid} ({fn})")
    print(f"\nDone. Patients available: {len(loaded)}")
    return loaded

if __name__ == "__main__":
    load_all()
