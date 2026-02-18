"""
Service Provider — Calendar App (App 2)
========================================
A second web application that uses the same OIDC IdP as App 1.

This app demonstrates the SSO experience:
- If you've already logged in to App 1 (Email App), the IdP remembers you
- When App 2 redirects you to the IdP, it sees your existing session
- You get a consent screen instead of a login screen — no password needed!
- That's Single Sign-On: one login, multiple apps

This app is structurally identical to App 1, but uses a different client_id,
redirect_uri, and port. In the real world, these would be completely separate
applications built by different teams.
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

app = FastAPI(title="Calendar App (Service Provider 2)")

IDP_BASE = "http://localhost:10000"
CLIENT_ID = "calendar-app"
CLIENT_SECRET = "calendar-app-secret"
REDIRECT_URI = "http://localhost:10002/callback"
APP_PORT = 10002
SESSION_COOKIE = "calendar_app_session"

app_sessions: dict[str, dict] = {}


@app.get("/", response_class=HTMLResponse)
def home(request: Request):
    session_id = request.cookies.get(SESSION_COOKIE)
    session = app_sessions.get(session_id) if session_id else None

    if session:
        return f"""
        <html>
        <head><title>Calendar App</title></head>
        <body style="font-family: sans-serif; max-width: 600px; margin: 40px auto;">
            <div style="background: #fce8e6; padding: 10px 20px; border-radius: 8px; display: inline-block;">
                Calendar App (Service Provider 2)
            </div>
            <h2>Welcome, {session['name']}!</h2>
            <div style="background: #f8f9fa; padding: 15px; border-radius: 8px; margin: 20px 0;">
                <p><strong>Email:</strong> {session.get('email', 'N/A')}</p>
                <p><strong>Subject ID:</strong> {session['sub']}</p>
                <p><strong>Authenticated via:</strong> OIDC SSO</p>
            </div>
            <div style="background: #d4edda; padding: 15px; border-radius: 8px; margin: 20px 0;">
                <strong>SSO Success!</strong> You were logged in automatically because
                you already had a session at the Identity Provider.
                No password was entered for this app!
            </div>
            <p>
                <a href="http://localhost:10001/" target="_blank"
                   style="background: #1a73e8; color: white; padding: 10px 20px;
                          text-decoration: none; border-radius: 4px;">
                    Visit Email App (App 1)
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
        <head><title>Calendar App — Login</title></head>
        <body style="font-family: sans-serif; max-width: 600px; margin: 40px auto;">
            <div style="background: #fce8e6; padding: 10px 20px; border-radius: 8px; display: inline-block;">
                Calendar App (Service Provider 2)
            </div>
            <h2>Calendar App</h2>
            <p>You need to sign in to access your calendar.</p>
            <a href="/login"
               style="background: #d93025; color: white; padding: 12px 24px;
                      text-decoration: none; border-radius: 4px; display: inline-block;">
                Sign in with SSO
            </a>
            <p style="color: #888; margin-top: 20px; font-size: 0.9em;">
                If you're already logged into the Email App, SSO will log you in automatically!
            </p>
        </body>
        </html>
        """


@app.get("/login")
def login():
    state = secrets.token_urlsafe(16)
    nonce = secrets.token_urlsafe(16)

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
    if error:
        return HTMLResponse(f"<h2>Authorization denied:</h2><p>{error}</p>")

    if not code:
        return HTMLResponse("<h2>Error: no authorization code received</h2>")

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

    try:
        claims = jwt.decode(
            tokens["id_token"],
            PUBLIC_KEY_PEM,
            algorithms=[ALGORITHM],
            audience=CLIENT_ID,
            issuer=ISSUER,
        )
    except jwt.InvalidTokenError as e:
        return HTMLResponse(f"<h2>ID token validation failed</h2><p>{e}</p>")

    session_id = secrets.token_urlsafe(32)
    app_sessions[session_id] = {
        "sub": claims["sub"],
        "name": claims.get("name", "Unknown"),
        "email": claims.get("email", ""),
    }

    response = RedirectResponse(url="/", status_code=302)
    response.set_cookie(key=SESSION_COOKIE, value=session_id, httponly=True, samesite="lax")
    return response


@app.get("/logout")
def logout(request: Request):
    session_id = request.cookies.get(SESSION_COOKIE)
    if session_id and session_id in app_sessions:
        del app_sessions[session_id]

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

    print(f"Starting Calendar App (SP 2) on http://localhost:{APP_PORT}")
    print(f"Open http://localhost:{APP_PORT} in your browser")
    uvicorn.run(app, host="0.0.0.0", port=APP_PORT)
