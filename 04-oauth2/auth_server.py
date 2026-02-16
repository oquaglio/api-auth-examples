"""
OAuth2 Authorization Server
============================
Implements the core OAuth2 authorization server endpoints (RFC 6749).

This server handles:
1. Authorization endpoint (/authorize) — where users log in and consent
2. Token endpoint (/token) — where clients exchange credentials for tokens
3. Token introspection (/introspect) — where resource servers validate tokens

Supported grant types:
- authorization_code: User logs in, gets a code, client exchanges code for token
- client_credentials: Machine-to-machine, no user involved
- password: Direct username/password (deprecated in OAuth 2.1)
"""

import hashlib
import base64
import secrets
from datetime import datetime, timedelta, timezone
from urllib.parse import urlencode

from fastapi import FastAPI, HTTPException, status, Form, Query
from fastapi.responses import HTMLResponse, RedirectResponse

import sys
import os
sys.path.insert(0, os.path.dirname(__file__))

from shared import store
from shared.models import AuthorizationCode, AccessToken

app = FastAPI(
    title="OAuth2 Authorization Server",
    description="Implements OAuth2 authorization and token endpoints.",
)

TOKEN_EXPIRY_MINUTES = 60
CODE_EXPIRY_SECONDS = 120


# ── Authorization Endpoint ─────────────────────────────────

@app.get("/authorize", response_class=HTMLResponse)
def authorize_page(
    response_type: str = Query(..., description="Must be 'code' for authorization code flow"),
    client_id: str = Query(...),
    redirect_uri: str = Query(...),
    scope: str = Query("read:profile"),
    state: str = Query("", description="CSRF protection — client should generate a random value"),
    code_challenge: str = Query("", description="PKCE code challenge"),
    code_challenge_method: str = Query("", description="PKCE method: 'S256' or 'plain'"),
):
    """
    Authorization endpoint — shows a login/consent page.

    In a real app, this would be a proper HTML page with your brand's login UI.
    Here we keep it minimal to focus on the OAuth2 mechanics.

    The `state` parameter is crucial for CSRF protection:
    - The client generates a random string and includes it in this request
    - The auth server returns it unchanged in the redirect
    - The client verifies it matches — if not, the request was forged
    """
    # Validate the client
    client = store.get_client(client_id)
    if not client:
        raise HTTPException(status_code=400, detail=f"Unknown client_id: {client_id}")

    if response_type != "code":
        raise HTTPException(status_code=400, detail="Only response_type=code is supported")

    # Validate redirect URI — THIS IS CRITICAL FOR SECURITY
    # Without this check, an attacker could register a malicious redirect URI
    # and steal authorization codes
    if redirect_uri not in client.redirect_uris:
        raise HTTPException(
            status_code=400,
            detail=f"Invalid redirect_uri. Registered URIs: {client.redirect_uris}",
        )

    # Show a login form (simplified — in production this would be a proper UI)
    return f"""
    <html>
    <head><title>OAuth2 Login</title></head>
    <body style="font-family: sans-serif; max-width: 500px; margin: 50px auto;">
        <h2>Sign in to authorize {client.client_name}</h2>
        <p>The application <strong>{client.client_name}</strong> is requesting access to:</p>
        <ul>
            {"".join(f"<li>{s}</li>" for s in scope.split())}
        </ul>
        <form method="POST" action="/authorize">
            <input type="hidden" name="client_id" value="{client_id}">
            <input type="hidden" name="redirect_uri" value="{redirect_uri}">
            <input type="hidden" name="scope" value="{scope}">
            <input type="hidden" name="state" value="{state}">
            <input type="hidden" name="response_type" value="{response_type}">
            <input type="hidden" name="code_challenge" value="{code_challenge}">
            <input type="hidden" name="code_challenge_method" value="{code_challenge_method}">
            <p>
                <label>Username: <input type="text" name="username" required></label><br><br>
                <label>Password: <input type="password" name="password" required></label>
            </p>
            <button type="submit" style="padding: 10px 20px;">Authorize</button>
        </form>
        <p style="color: gray; font-size: 0.9em;">
            Test users: alice/password123, bob/secret456
        </p>
    </body>
    </html>
    """


@app.post("/authorize")
def authorize_submit(
    client_id: str = Form(...),
    redirect_uri: str = Form(...),
    scope: str = Form("read:profile"),
    state: str = Form(""),
    response_type: str = Form("code"),
    username: str = Form(...),
    password: str = Form(...),
    code_challenge: str = Form(""),
    code_challenge_method: str = Form(""),
):
    """
    Process the login form and issue an authorization code.

    The authorization code is a short-lived, single-use token.
    The client will exchange it for an access token at the /token endpoint.

    Why not just return the access token directly?
    - The access token would be visible in the URL (via redirect)
    - The authorization code is single-use and expires quickly
    - The code exchange happens server-to-server (not in the browser)
    """
    # Validate client and redirect URI again
    client = store.get_client(client_id)
    if not client or redirect_uri not in client.redirect_uris:
        raise HTTPException(status_code=400, detail="Invalid client or redirect URI")

    # Authenticate the user
    user = store.verify_user_password(username, password)
    if not user:
        raise HTTPException(status_code=401, detail="Invalid credentials")

    # Generate authorization code
    code = secrets.token_urlsafe(32)
    store.save_authorization_code(AuthorizationCode(
        code=code,
        client_id=client_id,
        username=username,
        redirect_uri=redirect_uri,
        scope=scope,
        expires_at=datetime.now(timezone.utc) + timedelta(seconds=CODE_EXPIRY_SECONDS),
        code_challenge=code_challenge if code_challenge else None,
        code_challenge_method=code_challenge_method if code_challenge_method else None,
    ))

    # Redirect back to the client with the code
    # The `state` parameter is returned unchanged for CSRF verification
    params = {"code": code}
    if state:
        params["state"] = state

    redirect_url = f"{redirect_uri}?{urlencode(params)}"
    return RedirectResponse(url=redirect_url, status_code=302)


# ── Token Endpoint ─────────────────────────────────────────

@app.post("/token")
def token_endpoint(
    grant_type: str = Form(...),
    # Authorization Code flow params
    code: str = Form(""),
    redirect_uri: str = Form(""),
    code_verifier: str = Form(""),  # PKCE
    # Client Credentials & Password flow params
    client_id: str = Form(""),
    client_secret: str = Form(""),
    # Password flow params
    username: str = Form(""),
    password: str = Form(""),
    scope: str = Form(""),
):
    """
    Token endpoint — exchanges credentials for access tokens.

    Supports three grant types:
    1. authorization_code: Exchange an auth code for an access token
    2. client_credentials: Machine-to-machine (no user)
    3. password: Direct credentials (DEPRECATED in OAuth 2.1)
    """

    if grant_type == "authorization_code":
        return _handle_authorization_code(code, redirect_uri, client_id, client_secret, code_verifier)
    elif grant_type == "client_credentials":
        return _handle_client_credentials(client_id, client_secret, scope)
    elif grant_type == "password":
        return _handle_password_grant(client_id, client_secret, username, password, scope)
    else:
        raise HTTPException(status_code=400, detail=f"Unsupported grant_type: {grant_type}")


def _handle_authorization_code(
    code: str, redirect_uri: str, client_id: str, client_secret: str, code_verifier: str
) -> dict:
    """
    Authorization Code Grant — the most secure and most common OAuth2 flow.

    Steps:
    1. Look up the authorization code
    2. Verify it hasn't expired
    3. Verify the client_id matches
    4. Verify the redirect_uri matches
    5. Verify PKCE challenge (if used)
    6. Delete the code (single-use!)
    7. Issue an access token
    """
    # Authenticate the client
    client = store.verify_client_credentials(client_id, client_secret)
    if not client:
        raise HTTPException(status_code=401, detail="Invalid client credentials")

    # Look up the code
    auth_code = store.get_authorization_code(code)
    if not auth_code:
        raise HTTPException(status_code=400, detail="Invalid authorization code")

    # Verify expiry
    if datetime.now(timezone.utc) > auth_code.expires_at:
        store.delete_authorization_code(code)
        raise HTTPException(status_code=400, detail="Authorization code has expired")

    # Verify client_id and redirect_uri match
    if auth_code.client_id != client_id:
        raise HTTPException(status_code=400, detail="client_id mismatch")
    if auth_code.redirect_uri != redirect_uri:
        raise HTTPException(status_code=400, detail="redirect_uri mismatch")

    # Verify PKCE challenge (if the code was issued with one)
    if auth_code.code_challenge:
        if not code_verifier:
            raise HTTPException(status_code=400, detail="PKCE code_verifier required")

        if auth_code.code_challenge_method == "S256":
            # S256: code_challenge == BASE64URL(SHA256(code_verifier))
            computed = base64.urlsafe_b64encode(
                hashlib.sha256(code_verifier.encode()).digest()
            ).rstrip(b"=").decode()
        else:
            # plain: code_challenge == code_verifier
            computed = code_verifier

        if computed != auth_code.code_challenge:
            raise HTTPException(status_code=400, detail="PKCE verification failed")

    # Delete the code — it's single-use
    store.delete_authorization_code(code)

    # Issue access token
    return _issue_token(client_id, auth_code.username, auth_code.scope)


def _handle_client_credentials(client_id: str, client_secret: str, scope: str) -> dict:
    """
    Client Credentials Grant — machine-to-machine, no user involved.

    This is the simplest OAuth2 flow:
    1. Client sends its client_id + client_secret
    2. Server validates and returns an access token

    Use case: backend service calling another backend service.
    No user is involved, so the token has no `username` field.
    """
    client = store.verify_client_credentials(client_id, client_secret)
    if not client:
        raise HTTPException(status_code=401, detail="Invalid client credentials")

    if "client_credentials" not in client.allowed_grant_types:
        raise HTTPException(status_code=400, detail="Client not authorized for client_credentials grant")

    # Validate requested scopes
    requested_scopes = scope.split() if scope else client.allowed_scopes
    for s in requested_scopes:
        if s not in client.allowed_scopes:
            raise HTTPException(status_code=400, detail=f"Scope '{s}' not allowed for this client")

    return _issue_token(client_id, None, " ".join(requested_scopes))


def _handle_password_grant(
    client_id: str, client_secret: str, username: str, password: str, scope: str
) -> dict:
    """
    Resource Owner Password Credentials Grant — DEPRECATED in OAuth 2.1.

    Why it exists: For trusted first-party applications where the redirect-based
    flow isn't practical (e.g., a CLI tool owned by the API provider).

    Why it's deprecated:
    - The client sees the user's password directly (violates OAuth2's core principle)
    - No support for MFA, CAPTCHA, or other auth server security features
    - Users train themselves to enter passwords into arbitrary applications

    We include it for educational comparison with the authorization code flow.
    """
    # Authenticate the client
    client = store.verify_client_credentials(client_id, client_secret)
    if not client:
        raise HTTPException(status_code=401, detail="Invalid client credentials")

    if "password" not in client.allowed_grant_types:
        raise HTTPException(status_code=400, detail="Client not authorized for password grant")

    # Authenticate the user — the client has their password directly
    user = store.verify_user_password(username, password)
    if not user:
        raise HTTPException(status_code=401, detail="Invalid user credentials")

    requested_scopes = scope.split() if scope else client.allowed_scopes

    return _issue_token(client_id, username, " ".join(requested_scopes))


def _issue_token(client_id: str, username: str | None, scope: str) -> dict:
    """Helper to create and store an access token."""
    token_value = secrets.token_urlsafe(32)
    expires_at = datetime.now(timezone.utc) + timedelta(minutes=TOKEN_EXPIRY_MINUTES)

    token = AccessToken(
        token=token_value,
        client_id=client_id,
        username=username,
        scope=scope,
        expires_at=expires_at,
    )
    store.save_access_token(token)

    return {
        "access_token": token_value,
        "token_type": "bearer",
        "expires_in": TOKEN_EXPIRY_MINUTES * 60,
        "scope": scope,
    }


# ── Token Introspection ───────────────────────────────────

@app.post("/introspect")
def introspect_token(
    token: str = Form(...),
    client_id: str = Form(""),
    client_secret: str = Form(""),
):
    """
    Token introspection endpoint (RFC 7662).

    This is how the Resource Server validates tokens. It sends the token
    to the Auth Server and gets back whether it's active and its metadata.

    Why not just share the token store? Because in a real system, the auth
    server and resource server are separate services. Introspection provides
    a standardized API for token validation.
    """
    access_token = store.get_access_token(token)

    if not access_token or datetime.now(timezone.utc) > access_token.expires_at:
        return {"active": False}

    return {
        "active": True,
        "scope": access_token.scope,
        "client_id": access_token.client_id,
        "username": access_token.username,
        "token_type": access_token.token_type,
        "exp": int(access_token.expires_at.timestamp()),
    }


# ── Token Revocation ──────────────────────────────────────

@app.post("/revoke")
def revoke_token(token: str = Form(...)):
    """Revoke an access token (RFC 7009)."""
    store.revoke_access_token(token)
    return {"message": "Token revoked"}


# ── Metadata ──────────────────────────────────────────────

@app.get("/.well-known/oauth-authorization-server")
def metadata():
    """
    Authorization Server Metadata (RFC 8414).
    Clients can discover endpoints and capabilities automatically.
    """
    return {
        "issuer": "http://localhost:9000",
        "authorization_endpoint": "http://localhost:9000/authorize",
        "token_endpoint": "http://localhost:9000/token",
        "introspection_endpoint": "http://localhost:9000/introspect",
        "revocation_endpoint": "http://localhost:9000/revoke",
        "grant_types_supported": ["authorization_code", "client_credentials", "password"],
        "response_types_supported": ["code"],
        "scopes_supported": ["read:profile", "read:data", "write:data"],
        "code_challenge_methods_supported": ["S256", "plain"],
    }


@app.get("/health")
def health():
    return {"status": "ok"}


if __name__ == "__main__":
    import uvicorn

    print("Starting OAuth2 Authorization Server on http://localhost:9000")
    print("Swagger UI available at http://localhost:9000/docs")
    print("Metadata: http://localhost:9000/.well-known/oauth-authorization-server")
    print("\nTest users: alice/password123, bob/secret456")
    print("Test clients: webapp-client/webapp-secret, service-client/service-secret")
    uvicorn.run(app, host="0.0.0.0", port=9000)
