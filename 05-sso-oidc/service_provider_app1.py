"""
Service Provider — Email App (App 1)
=====================================
A web application that uses OIDC SSO for authentication.

This app doesn't handle passwords at all — it delegates authentication
entirely to the Identity Provider. When the user clicks "Login", they're
redirected to the IdP, which handles the login and returns an ID token.

To see SSO in action:
1. Log in to this app (you'll enter credentials at the IdP)
2. Then visit App 2 (service_provider_app2.py on port 10002)
3. App 2 redirects you to the IdP, but the IdP remembers you!
4. You get logged into App 2 WITHOUT entering credentials again
"""

import secrets
from urllib.parse import urlencode

import httpx
import jwt
from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, RedirectResponse

import sys
import os
sys.path.insert(0, os.path.dirname(__file__))

from shared.oidc_config import ISSUER, PUBLIC_KEY_PEM, ALGORITHM

app = FastAPI(title="Email App (Service Provider 1)")

IDP_BASE = "http://localhost:10000"
CLIENT_ID = "email-app"
CLIENT_SECRET = "email-app-secret"
REDIRECT_URI = "http://localhost:10001/callback"
APP_PORT = 10001
SESSION_COOKIE = "email_app_session"

# Local app sessions (separate from IdP sessions)
app_sessions: dict[str, dict] = {}


@app.get("/", response_class=HTMLResponse)
def home(request: Request):
    """Home page — shows login button or user info."""
    session_id = request.cookies.get(SESSION_COOKIE)
    session = app_sessions.get(session_id) if session_id else None

    if session:
        return f"""
        <html>
        <head><title>Email App</title></head>
        <body style="font-family: sans-serif; max-width: 600px; margin: 40px auto;">
            <div style="background: #e8f0fe; padding: 10px 20px; border-radius: 8px; display: inline-block;">
                Email App (Service Provider 1)
            </div>
            <h2>Welcome, {session['name']}!</h2>
            <div style="background: #f8f9fa; padding: 15px; border-radius: 8px; margin: 20px 0;">
                <p><strong>Email:</strong> {session.get('email', 'N/A')}</p>
                <p><strong>Subject ID:</strong> {session['sub']}</p>
                <p><strong>Authenticated via:</strong> OIDC SSO</p>
            </div>
            <p style="color: #666;">
                You authenticated at the Identity Provider, not here.
                This app never saw your password.
            </p>
            <p>
                <a href="http://localhost:10002/" target="_blank"
                   style="background: #1a73e8; color: white; padding: 10px 20px;
                          text-decoration: none; border-radius: 4px;">
                    Visit Calendar App (App 2) — SSO will log you in automatically!
                </a>
            </p>
            <p style="margin-top: 20px;">
                <a href="/logout" style="color: #d93025;">Logout</a>
            </p>
        </body>
        </html>
        """
    else:
        return f"""
        <html>
        <head><title>Email App — Login</title></head>
        <body style="font-family: sans-serif; max-width: 600px; margin: 40px auto;">
            <div style="background: #e8f0fe; padding: 10px 20px; border-radius: 8px; display: inline-block;">
                Email App (Service Provider 1)
            </div>
            <h2>Email App</h2>
            <p>You need to sign in to access your email.</p>
            <a href="/login"
               style="background: #1a73e8; color: white; padding: 12px 24px;
                      text-decoration: none; border-radius: 4px; display: inline-block;">
                Sign in with SSO
            </a>
            <p style="color: #888; margin-top: 20px; font-size: 0.9em;">
                You will be redirected to the Identity Provider to sign in.
            </p>
        </body>
        </html>
        """


@app.get("/login")
def login():
    """Redirect to the IdP's authorization endpoint."""
    state = secrets.token_urlsafe(16)
    nonce = secrets.token_urlsafe(16)

    # Store state and nonce for verification in the callback
    # In production, store these server-side tied to the user's browser session
    params = {
        "response_type": "code",
        "client_id": CLIENT_ID,
        "redirect_uri": REDIRECT_URI,
        "scope": "openid profile email",
        "state": state,
        "nonce": nonce,
    }

    return RedirectResponse(
        url=f"{IDP_BASE}/authorize?{urlencode(params)}",
        status_code=302,
    )


@app.get("/callback")
def callback(request: Request, code: str = "", state: str = "", error: str = ""):
    """
    OIDC callback — the IdP redirects back here with an authorization code.

    This is where the OIDC flow differs from plain OAuth2:
    we receive and validate an `id_token` in addition to the access_token.
    """
    if error:
        return HTMLResponse(f"<h2>Authorization denied:</h2><p>{error}</p>")

    if not code:
        return HTMLResponse("<h2>Error: no authorization code received</h2>")

    # Exchange the code for tokens (server-to-server, not in the browser)
    with httpx.Client() as client:
        token_response = client.post(
            f"{IDP_BASE}/token",
            data={
                "grant_type": "authorization_code",
                "code": code,
                "redirect_uri": REDIRECT_URI,
                "client_id": CLIENT_ID,
                "client_secret": CLIENT_SECRET,
            },
        )

    if token_response.status_code != 200:
        return HTMLResponse(f"<h2>Token exchange failed</h2><p>{token_response.text}</p>")

    tokens = token_response.json()
    id_token = tokens["id_token"]

    # Validate the ID token — THIS IS CRITICAL
    # We verify the signature using the IdP's public key to ensure:
    # 1. The token was issued by our trusted IdP
    # 2. The token hasn't been tampered with
    # 3. The token is meant for us (audience check)
    try:
        claims = jwt.decode(
            id_token,
            PUBLIC_KEY_PEM,
            algorithms=[ALGORITHM],
            audience=CLIENT_ID,
            issuer=ISSUER,
        )
    except jwt.InvalidTokenError as e:
        return HTMLResponse(f"<h2>ID token validation failed</h2><p>{e}</p>")

    # Create a local app session
    session_id = secrets.token_urlsafe(32)
    app_sessions[session_id] = {
        "sub": claims["sub"],
        "name": claims.get("name", "Unknown"),
        "email": claims.get("email", ""),
        "id_token_claims": claims,
    }

    response = RedirectResponse(url="/", status_code=302)
    response.set_cookie(key=SESSION_COOKIE, value=session_id, httponly=True, samesite="lax")
    return response


@app.get("/logout")
def logout(request: Request):
    """Log out from this app and optionally from the IdP."""
    session_id = request.cookies.get(SESSION_COOKIE)
    if session_id and session_id in app_sessions:
        del app_sessions[session_id]

    # Redirect to the IdP's logout endpoint to also end the SSO session
    response = RedirectResponse(
        url=f"{IDP_BASE}/logout?{urlencode({'post_logout_redirect_uri': f'http://localhost:{APP_PORT}/'})}",
        status_code=302,
    )
    response.delete_cookie(SESSION_COOKIE)
    return response


@app.get("/health")
def health():
    return {"status": "ok"}


if __name__ == "__main__":
    import uvicorn

    print(f"Starting Email App (SP 1) on http://localhost:{APP_PORT}")
    print(f"Open http://localhost:{APP_PORT} in your browser")
    uvicorn.run(app, host="0.0.0.0", port=APP_PORT)
