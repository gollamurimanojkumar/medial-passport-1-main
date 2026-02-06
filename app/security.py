import os, httpx, jwt as pyjwt
from fastapi import HTTPException, Request, Cookie
from typing import Iterable, Optional
from authlib.jose import JsonWebKey, jwt as authlib_jwt, JoseError

AUTH_MODE  = os.getenv("AUTH_MODE", "local").lower()

# OIDC settings (when AUTH_MODE=oidc)
OIDC_ISSUER    = os.getenv("OIDC_ISSUER")
OIDC_CLIENT_ID = os.getenv("OIDC_CLIENT_ID")
JWKS_URL       = f"{OIDC_ISSUER}/protocol/openid-connect/certs" if OIDC_ISSUER else None

# Local JWT settings (when AUTH_MODE=local)
JWT_SECRET   = os.getenv("JWT_SECRET", "change-me")
JWT_ISSUER   = os.getenv("JWT_ISSUER", "http://local-medpass")
JWT_AUDIENCE = os.getenv("JWT_AUDIENCE", "mpp-client")

_jwks = None
def _get_jwks():
    global _jwks
    if _jwks is None:
        if not JWKS_URL:
            raise HTTPException(500, "OIDC not configured")
        r = httpx.get(JWKS_URL, timeout=10)
        r.raise_for_status()
        _jwks = JsonWebKey.import_key_set(r.json())
    return _jwks

def _decode(token: str) -> dict:
    if not token:
        raise HTTPException(401, "Not authenticated")
    if AUTH_MODE == "oidc":
        try:
            claims = authlib_jwt.decode(token, _get_jwks()); claims.validate()
        except JoseError:
            raise HTTPException(401, "Invalid token")
        # iss/aud checks
        if claims.get("iss") != OIDC_ISSUER:
            raise HTTPException(401, "Bad issuer")
        aud = claims.get("aud")
        ok = (OIDC_CLIENT_ID in aud) if isinstance(aud, list) else (aud == OIDC_CLIENT_ID)
        if not ok:
            raise HTTPException(401, "Bad audience")
        return claims
    # local
    try:
        claims = pyjwt.decode(
            token, JWT_SECRET, algorithms=["HS256"],
            audience=JWT_AUDIENCE, issuer=JWT_ISSUER
        )
        return claims
    except Exception:
        raise HTTPException(401, "Invalid token")

def require_scopes(*required_scopes: str, allow_anonymous: bool = False):
    """
    Accept a token from Authorization: Bearer or from HttpOnly cookie 'access_token'.
    If allow_anonymous=True and no token is present, returns an anonymous identity.
    """
    req_scopes = set(required_scopes)

    async def _dep(request: Request, access_token: Optional[str] = Cookie(None)):
        token = None
        auth = request.headers.get("Authorization")
        if auth and auth.startswith("Bearer "):
            token = auth.split(" ", 1)[1]
        elif access_token:
            token = access_token
        elif allow_anonymous and not req_scopes:
            return {"sub": "anonymous", "scope": ""}  # no token, anonymous view
        else:
            raise HTTPException(401, "Not authenticated")

        claims = _decode(token)
        token_scopes = set((claims.get("scope") or "").split())
        missing = req_scopes - token_scopes
        if missing:
            raise HTTPException(403, f"Missing scope(s): {', '.join(sorted(missing))}")
        return claims

    return _dep
