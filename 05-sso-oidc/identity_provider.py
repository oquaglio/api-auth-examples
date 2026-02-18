"""
OIDC Identity Provider (IdP)
============================
A mock OpenID Connect Identity Provider that demonstrates SSO.

This is the central login service. Users authenticate here ONCE, and then
any Service Provider (application) that trusts this IdP can grant access
without asking the user to log in again — that's Single Sign-On.

OIDC (OpenID Connect) builds on top of OAuth2 by adding:
1. The `id_token` — a JWT that tells the app WHO the user is
2. The `/userinfo` endpoint — returns profile data about the user
3. Discovery — `/.well-known/openid-configuration` lets apps auto-configure
4. Standard scopes — `openid`, `profile`, `email`

This IdP implements the Authorization Code flow (same as OAuth2 demo 04)
but adds the OIDC-specific pieces.
"""

import secrets
from datetime import datetime, timedelta, timezone
from urllib.parse import urlencode

import jwt
from fastapi import FastAPI, HTTPException, Form, Query, Request, Depends
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.templating import Jinja2Templates
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from passlib.hash import bcrypt

import sys
import os
sys.path.insert(0, os.path.dirname(__file__))

from shared.oidc_config import (
    PRIVATE_KEY_PEM, PUBLIC_KEY_PEM, KEY_ID, ISSUER, ALGORITHM,
    get_jwks, get_discovery_document,
)

app = FastAPI(
    title="OIDC Identity Provider",
    description="Mock OpenID Connect Identity Provider for SSO demos.",
)

templates = Jinja2Templates(directory=os.path.join(os.path.dirname(__file__), "templates"))
security = HTTPBearer()

# ── User store ─────────────────────────────────────────────
USERS = {
    "alice": {
        "password_hash": bcrypt.hash("password123"),
        "email": "alice@example.com",
        "name": "Alice Johnson",
        "sub": "user-001",
    },
    "bob": {
        "password_hash": bcrypt.hash("secret456"),
        "email": "bob@example.com",
        "name": "Bob Smith",
        "sub": "user-002",
    },
}

# ── Registered clients (Service Providers) ─────────────────
CLIENTS = {
    "email-app": {
        "client_secret": "email-app-secret",
        "client_name": "Email App",
        "redirect_uris": ["http://localhost:10001/callback"],
    },
    "calendar-app": {
        "client_secret": "calendar-app-secret",
        "client_name": "Calendar App",
        "redirect_uris": ["http://localhost:10002/callback"],
    },
}

# ── In-memory stores ──────────────────────────────────────
# IdP sessions: tracks which users are currently logged in at the IdP.
# This is the KEY to SSO — if a session exists, the user doesn't need
# to re-enter credentials when a second app redirects them here.
idp_sessions: dict[str, dict] = {}  # session_id -> {username, created_at}

# Authorization codes (same as OAuth2)
auth_codes: dict[str, dict] = {}

# Access tokens for /userinfo
access_tokens: dict[str, dict] = {}

CODE_EXPIRY_SECONDS = 120
TOKEN_EXPIRY_MINUTES = 60
SESSION_COOKIE_NAME = "idp_session"


# ── OIDC Discovery Endpoints ──────────────────────────────

@app.get("/.well-known/openid-configuration")
def openid_configuration():
    """
    OIDC Discovery endpoint.

    Service Providers fetch this first to learn where all the other
    endpoints are. This enables auto-configuration — the SP only needs
    to know the IdP's base URL, and it can discover everything else.

    Try Google's: https://accounts.google.com/.well-known/openid-configuration
    """
    return get_discovery_document()


@app.get("/.well-known/jwks.json")
def jwks():
    """
    JSON Web Key Set — the public keys used to verify ID token signatures.

    Service Providers download these keys and use them to verify that
    ID tokens were really signed by this IdP (and not forged).
    """
    return get_jwks()


# ── Authorization Endpoint ─────────────────────────────────

def _get_session_username(request: Request) -> str | None:
    """Check if the user has an active IdP session via cookie."""
    session_id = request.cookies.get(SESSION_COOKIE_NAME)
    if session_id and session_id in idp_sessions:
        return idp_sessions[session_id]["username"]
    return None


@app.get("/authorize", response_class=HTMLResponse)
def authorize(
    request: Request,
    response_type: str = Query("code"),
    client_id: str = Query(...),
    redirect_uri: str = Query(...),
    scope: str = Query("openid profile email"),
    state: str = Query(""),
    nonce: str = Query(""),
):
    """
    Authorization endpoint — the entry point for SSO.

    When a Service Provider wants to authenticate a user, it redirects
    the user's browser here. Two things can happen:

    1. User has NO IdP session → show the login page
    2. User HAS an IdP session → show the consent page (no password needed!)

    Case 2 is the SSO magic: the user logged in at some other app, and
    the IdP remembers them via a session cookie.
    """
    client = CLIENTS.get(client_id)
    if not client:
        raise HTTPException(status_code=400, detail=f"Unknown client_id: {client_id}")

    if redirect_uri not in client["redirect_uris"]:
        raise HTTPException(status_code=400, detail="Invalid redirect_uri")

    scopes = scope.split()
    if "openid" not in scopes:
        raise HTTPException(status_code=400, detail="OIDC requires the 'openid' scope")

    # Check for existing IdP session (SSO check)
    username = _get_session_username(request)

    if username:
        # SSO! User is already logged in — show consent page, not login page
        user = USERS[username]
        return templates.TemplateResponse("consent.html", {
            "request": request,
            "username": username,
            "email": user["email"],
            "client_name": client["client_name"],
            "client_id": client_id,
            "redirect_uri": redirect_uri,
            "scope_str": scope,
            "scopes": scopes,
            "state": state,
            "nonce": nonce,
        })
    else:
        # No session — show login page
        return templates.TemplateResponse("login.html", {
            "request": request,
            "client_name": client["client_name"],
            "client_id": client_id,
            "redirect_uri": redirect_uri,
            "scope_str": scope,
            "scopes": scopes,
            "state": state,
            "nonce": nonce,
        })


@app.post("/authorize")
def authorize_login(
    request: Request,
    client_id: str = Form(...),
    redirect_uri: str = Form(...),
    scope: str = Form("openid profile email"),
    state: str = Form(""),
    nonce: str = Form(""),
    response_type: str = Form("code"),
    username: str = Form(...),
    password: str = Form(...),
):
    """Process login form submission — authenticate and create IdP session."""
    client = CLIENTS.get(client_id)
    if not client or redirect_uri not in client["redirect_uris"]:
        raise HTTPException(status_code=400, detail="Invalid client or redirect URI")

    user = USERS.get(username)
    if not user or not bcrypt.verify(password, user["password_hash"]):
        raise HTTPException(status_code=401, detail="Invalid credentials")

    # Create IdP session — this is what enables SSO
    session_id = secrets.token_urlsafe(32)
    idp_sessions[session_id] = {
        "username": username,
        "created_at": datetime.now(timezone.utc),
    }

    # Issue authorization code
    code = secrets.token_urlsafe(32)
    auth_codes[code] = {
        "client_id": client_id,
        "username": username,
        "redirect_uri": redirect_uri,
        "scope": scope,
        "nonce": nonce,
        "expires_at": datetime.now(timezone.utc) + timedelta(seconds=CODE_EXPIRY_SECONDS),
    }

    # Redirect back to the Service Provider with the code
    params = {"code": code}
    if state:
        params["state"] = state

    response = RedirectResponse(
        url=f"{redirect_uri}?{urlencode(params)}",
        status_code=302,
    )
    # Set the IdP session cookie — this persists across different SP redirects
    response.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=session_id,
        httponly=True,
        max_age=3600,
        samesite="lax",
    )
    return response


@app.post("/authorize/consent")
def authorize_consent(
    request: Request,
    client_id: str = Form(...),
    redirect_uri: str = Form(...),
    scope: str = Form("openid profile email"),
    state: str = Form(""),
    nonce: str = Form(""),
    username: str = Form(...),
    action: str = Form(...),
):
    """Process consent form — user is already logged in (SSO path)."""
    if action == "deny":
        params = {"error": "access_denied", "error_description": "User denied consent"}
        if state:
            params["state"] = state
        return RedirectResponse(
            url=f"{redirect_uri}?{urlencode(params)}",
            status_code=302,
        )

    # Issue authorization code (user already authenticated via session)
    code = secrets.token_urlsafe(32)
    auth_codes[code] = {
        "client_id": client_id,
        "username": username,
        "redirect_uri": redirect_uri,
        "scope": scope,
        "nonce": nonce,
        "expires_at": datetime.now(timezone.utc) + timedelta(seconds=CODE_EXPIRY_SECONDS),
    }

    params = {"code": code}
    if state:
        params["state"] = state

    return RedirectResponse(
        url=f"{redirect_uri}?{urlencode(params)}",
        status_code=302,
    )


# ── Token Endpoint ─────────────────────────────────────────

@app.post("/token")
def token_endpoint(
    grant_type: str = Form(...),
    code: str = Form(...),
    redirect_uri: str = Form(...),
    client_id: str = Form(...),
    client_secret: str = Form(...),
):
    """
    Token endpoint — exchange authorization code for tokens.

    This is where OIDC differs from plain OAuth2: in addition to an
    access_token, we also return an `id_token` — a JWT containing
    identity claims about the user.

    The id_token is the core OIDC addition. It tells the Service Provider:
    - WHO the user is (sub, name, email)
    - WHEN they authenticated (auth_time)
    - WHO issued the token (iss)
    - WHO the token is for (aud)
    """
    if grant_type != "authorization_code":
        raise HTTPException(status_code=400, detail="Only authorization_code grant supported")

    # Verify client credentials
    client = CLIENTS.get(client_id)
    if not client or client["client_secret"] != client_secret:
        raise HTTPException(status_code=401, detail="Invalid client credentials")

    # Look up and validate the authorization code
    code_data = auth_codes.get(code)
    if not code_data:
        raise HTTPException(status_code=400, detail="Invalid authorization code")

    if datetime.now(timezone.utc) > code_data["expires_at"]:
        del auth_codes[code]
        raise HTTPException(status_code=400, detail="Authorization code expired")

    if code_data["client_id"] != client_id or code_data["redirect_uri"] != redirect_uri:
        raise HTTPException(status_code=400, detail="Code was issued for a different client/redirect")

    # Single-use: delete the code
    del auth_codes[code]

    username = code_data["username"]
    user = USERS[username]
    now = datetime.now(timezone.utc)

    # Build the ID token (JWT) — the OIDC-specific piece
    id_token_claims = {
        "iss": ISSUER,                          # Issuer: this IdP
        "sub": user["sub"],                     # Subject: unique user identifier
        "aud": client_id,                       # Audience: the requesting client
        "exp": now + timedelta(minutes=TOKEN_EXPIRY_MINUTES),
        "iat": now,                             # Issued at
        "auth_time": int(now.timestamp()),      # When the user actually authenticated
        "nonce": code_data["nonce"],            # Replay protection (client-provided)
    }

    # Add claims based on requested scopes
    scopes = code_data["scope"].split()
    if "profile" in scopes:
        id_token_claims["name"] = user["name"]
    if "email" in scopes:
        id_token_claims["email"] = user["email"]
        id_token_claims["email_verified"] = True

    # Sign the ID token with the IdP's private key
    id_token = jwt.encode(
        id_token_claims,
        PRIVATE_KEY_PEM,
        algorithm=ALGORITHM,
        headers={"kid": KEY_ID},
    )

    # Also issue an access token for the /userinfo endpoint
    access_token_value = secrets.token_urlsafe(32)
    access_tokens[access_token_value] = {
        "username": username,
        "scope": code_data["scope"],
        "expires_at": now + timedelta(minutes=TOKEN_EXPIRY_MINUTES),
    }

    return {
        "access_token": access_token_value,
        "token_type": "bearer",
        "expires_in": TOKEN_EXPIRY_MINUTES * 60,
        "id_token": id_token,
        "scope": code_data["scope"],
    }


# ── UserInfo Endpoint ──────────────────────────────────────

@app.get("/userinfo")
def userinfo(credentials: HTTPAuthorizationCredentials = Depends(security)):
    """
    UserInfo endpoint — returns claims about the authenticated user.

    This is an alternative to reading claims from the id_token.
    Some claims might be too large for the id_token (which travels in URLs),
    so they're available here instead.

    The access_token (not the id_token) is used to authenticate this request.
    """
    token = credentials.credentials
    token_data = access_tokens.get(token)

    if not token_data or datetime.now(timezone.utc) > token_data["expires_at"]:
        raise HTTPException(status_code=401, detail="Invalid or expired access token")

    username = token_data["username"]
    user = USERS[username]
    scopes = token_data["scope"].split()

    response = {"sub": user["sub"]}

    if "profile" in scopes:
        response["name"] = user["name"]
        response["preferred_username"] = username
    if "email" in scopes:
        response["email"] = user["email"]
        response["email_verified"] = True

    return response


# ── Logout Endpoint ────────────────────────────────────────

@app.get("/logout")
def logout(
    request: Request,
    post_logout_redirect_uri: str = Query(""),
):
    """
    RP-Initiated Logout — end the IdP session.

    When a user logs out from one Service Provider, it can redirect to
    this endpoint to also end the IdP session. This means the next time
    any SP tries to use SSO, the user will be asked to log in again.

    In a full implementation, this would also notify all other SPs that
    the session is ended (back-channel logout / front-channel logout).
    """
    session_id = request.cookies.get(SESSION_COOKIE_NAME)

    if session_id and session_id in idp_sessions:
        del idp_sessions[session_id]

    if post_logout_redirect_uri:
        response = RedirectResponse(url=post_logout_redirect_uri, status_code=302)
    else:
        response = HTMLResponse("""
            <html><body style="font-family: sans-serif; text-align: center; margin-top: 50px;">
            <h2>Logged out from Identity Provider</h2>
            <p>Your SSO session has been ended. You will need to log in again.</p>
            </body></html>
        """)

    response.delete_cookie(SESSION_COOKIE_NAME)
    return response


@app.get("/health")
def health():
    return {"status": "ok"}


if __name__ == "__main__":
    import uvicorn

    print("Starting OIDC Identity Provider on http://localhost:10000")
    print("Swagger UI: http://localhost:10000/docs")
    print("Discovery:  http://localhost:10000/.well-known/openid-configuration")
    print("JWKS:       http://localhost:10000/.well-known/jwks.json")
    print("\nTest users: alice/password123, bob/secret456")
    print("Registered clients: email-app, calendar-app")
    uvicorn.run(app, host="0.0.0.0", port=10000)
