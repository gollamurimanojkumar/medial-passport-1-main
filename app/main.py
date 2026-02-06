import os, time
from dotenv import load_dotenv

#  Load env BEFORE importing anything that reads os.getenv
load_dotenv()

from fastapi import FastAPI, Body, Depends
from fastapi.responses import RedirectResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from authlib.integrations.starlette_client import OAuth

from app.routes import patient
from app.security import require_scopes
from app.crypto import ensure_keys_loaded

AUTH_MODE = os.getenv("AUTH_MODE", "local").lower()

# Fail fast if crypto keys are missing/invalid
ensure_keys_loaded()

app = FastAPI(title="Digital Medical Passport")

# 1) API first
app.include_router(patient.router, prefix="/api")

@app.get("/health")
def health():
    return {"status": "ok", "mode": AUTH_MODE}

# Probe to see identity; allows anonymous if no/invalid token
@app.get("/whoami")
def whoami(claims = Depends(require_scopes(allow_anonymous=True))):
    return {"claims": claims}

# 2) Local JWT auth (dev)
if AUTH_MODE == "local":
    import jwt as pyjwt
    JWT_SECRET  = os.getenv("JWT_SECRET", "change-me")
    JWT_ISSUER  = os.getenv("JWT_ISSUER", "http://local-medpass")
    JWT_AUD     = os.getenv("JWT_AUDIENCE", "mpp-client")
    DEV_USER    = os.getenv("DEV_USER", "clinician")
    DEV_PASS    = os.getenv("DEV_PASS", "pass")

    @app.post("/dev/login")
    def dev_login(username: str = Body(...), password: str = Body(...)):
        if username != DEV_USER or password != DEV_PASS:
            return JSONResponse({"error": "bad credentials"}, status_code=401)
        now = int(time.time())
        claims = {
            "iss": JWT_ISSUER,
            "aud": JWT_AUD,
            "sub": username,
            "scope": "openid profile email patient/*.read patient/*.write",
            "iat": now,
            "exp": now + 3600,
        }
        token = pyjwt.encode(claims, JWT_SECRET, algorithm="HS256")
        resp = JSONResponse({"status": "ok", "access_token": token})
        # HttpOnly cookie for server-side auth; we also return the token for the Authorization header
        resp.set_cookie("access_token", token, httponly=True, samesite="Lax", path="/")
        return resp

    @app.post("/dev/logout")
    def dev_logout():
        resp = JSONResponse({"status": "ok"})
        resp.delete_cookie("access_token", path="/")
        return resp

# 3) OIDC / SMART-on-FHIR (only if AUTH_MODE=oidc)
if AUTH_MODE == "oidc":
    oauth = OAuth()
    oauth.register(
        name="oidc",
        client_id=os.getenv("OIDC_CLIENT_ID"),
        client_secret=os.getenv("OIDC_CLIENT_SECRET"),
        server_metadata_url=f"{os.getenv('OIDC_ISSUER')}/.well-known/openid-configuration",
        client_kwargs={"scope": "openid profile email patient/*.read patient/*.write"},
    )

    @app.get("/login")
    async def login(request):
        redirect_uri = request.url_for("auth_callback")
        return await oauth.oidc.authorize_redirect(request, redirect_uri)

    @app.get("/auth/callback")
    async def auth_callback(request):
        token = await oauth.oidc.authorize_access_token(request)
        resp = RedirectResponse(url="/")
        resp.set_cookie("access_token", token["access_token"], httponly=True, samesite="Lax", path="/")
        return resp

# 4) Mount static last
app.mount("/", StaticFiles(directory="app/static", html=True), name="static")
