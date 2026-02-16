"""
OAuth2 Authorization Code Flow Demo (with PKCE)
================================================
The most common and most secure OAuth2 flow for web and mobile apps.

This is the flow you experience when you click "Sign in with Google/GitHub":
1. The app redirects you to the auth server's login page
2. You log in and approve the requested permissions
3. The auth server redirects you back to the app with a short-lived code
4. The app exchanges the code for an access token (server-to-server)
5. The app uses the access token to call APIs on your behalf

Key security property: The app NEVER sees your password. You type it directly
into the auth server's page. The app only receives a code and then a token.

PKCE (Proof Key for Code Exchange, pronounced "pixy") adds an extra layer:
- The client generates a random `code_verifier`
- Sends a hash of it (`code_challenge`) with the initial request
- Must prove knowledge of the `code_verifier` when exchanging the code
- This prevents authorization code interception attacks

This demo starts a tiny local HTTP server to capture the redirect callback,
simulating what a web application would do.
"""

import hashlib
import base64
import secrets
import threading
import time
import webbrowser
from http.server import HTTPServer, BaseHTTPRequestHandler
from urllib.parse import urlparse, parse_qs, urlencode

import httpx

AUTH_SERVER = "http://localhost:9000"
RESOURCE_SERVER = "http://localhost:9001"
CALLBACK_PORT = 8080
REDIRECT_URI = f"http://localhost:{CALLBACK_PORT}/callback"

GREEN = "\033[92m"
RED = "\033[91m"
YELLOW = "\033[93m"
CYAN = "\033[96m"
RESET = "\033[0m"
BOLD = "\033[1m"

# Shared state for the callback handler
_received_code = None
_received_state = None


class CallbackHandler(BaseHTTPRequestHandler):
    """Handles the OAuth2 redirect callback."""

    def do_GET(self):
        global _received_code, _received_state

        parsed = urlparse(self.path)
        params = parse_qs(parsed.query)

        _received_code = params.get("code", [None])[0]
        _received_state = params.get("state", [None])[0]

        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.end_headers()
        self.wfile.write(b"""
            <html><body style="font-family: sans-serif; text-align: center; margin-top: 50px;">
            <h2>Authorization successful!</h2>
            <p>You can close this tab and return to the terminal.</p>
            </body></html>
        """)

    def log_message(self, format, *args):
        pass  # Suppress HTTP server logs


def generate_pkce_pair():
    """
    Generate PKCE code_verifier and code_challenge.

    The code_verifier is a random string (43-128 chars).
    The code_challenge is SHA256(code_verifier), Base64url-encoded.

    The client sends the challenge with the initial request, then proves
    knowledge of the verifier when exchanging the code. This prevents
    an attacker who intercepts the authorization code from using it,
    because they don't have the verifier.
    """
    code_verifier = secrets.token_urlsafe(32)
    code_challenge = base64.urlsafe_b64encode(
        hashlib.sha256(code_verifier.encode()).digest()
    ).rstrip(b"=").decode()

    return code_verifier, code_challenge


def main():
    global _received_code, _received_state

    print(f"{BOLD}OAuth2 Authorization Code Flow (with PKCE){RESET}")
    print("The most common OAuth2 flow for web and mobile apps.\n")

    # ── Step 1: Generate PKCE pair ─────────────────────────
    print(f"{CYAN}Step 1: Generate PKCE code_verifier and code_challenge{RESET}")
    code_verifier, code_challenge = generate_pkce_pair()
    print(f"  code_verifier:  {code_verifier}")
    print(f"  code_challenge: {code_challenge}")
    print(f"  method:         S256 (SHA-256 hash)\n")

    # ── Step 2: Generate state for CSRF protection ─────────
    state = secrets.token_urlsafe(16)
    print(f"{CYAN}Step 2: Generate random state for CSRF protection{RESET}")
    print(f"  state: {state}\n")

    # ── Step 3: Build the authorization URL ────────────────
    auth_params = {
        "response_type": "code",
        "client_id": "webapp-client",
        "redirect_uri": REDIRECT_URI,
        "scope": "read:profile read:data",
        "state": state,
        "code_challenge": code_challenge,
        "code_challenge_method": "S256",
    }
    auth_url = f"{AUTH_SERVER}/authorize?{urlencode(auth_params)}"

    print(f"{CYAN}Step 3: Redirect user to authorization server{RESET}")
    print(f"  URL: {auth_url}\n")

    # ── Step 4: Start callback server and open browser ─────
    print(f"{YELLOW}Step 4: Starting local callback server on port {CALLBACK_PORT}{RESET}")
    print(f"  Waiting for the auth server to redirect back...\n")

    server = HTTPServer(("localhost", CALLBACK_PORT), CallbackHandler)
    server_thread = threading.Thread(target=server.handle_request, daemon=True)
    server_thread.start()

    # Open the browser for the user to log in
    print(f"  {YELLOW}Opening browser... Log in with alice/password123 or bob/secret456{RESET}")
    print(f"  {YELLOW}If the browser doesn't open, visit:{RESET}")
    print(f"  {auth_url}\n")
    webbrowser.open(auth_url)

    # Wait for the callback
    server_thread.join(timeout=120)
    server.server_close()

    if not _received_code:
        print(f"{RED}Timed out waiting for authorization callback.{RESET}")
        return

    # ── Step 5: Verify state parameter ─────────────────────
    print(f"{CYAN}Step 5: Verify the state parameter (CSRF protection){RESET}")
    print(f"  Sent:     {state}")
    print(f"  Received: {_received_state}")

    if _received_state != state:
        print(f"  {RED}STATE MISMATCH — possible CSRF attack! Aborting.{RESET}")
        return
    print(f"  {GREEN}State matches — no CSRF detected.{RESET}\n")

    # ── Step 6: Exchange code for token ────────────────────
    print(f"{CYAN}Step 6: Exchange authorization code for access token{RESET}")
    print(f"  This happens server-to-server (not in the browser).")
    print(f"  Authorization code: {_received_code[:30]}...")
    print(f"  code_verifier: {code_verifier} (proves we initiated the flow)\n")

    with httpx.Client() as client:
        response = client.post(
            f"{AUTH_SERVER}/token",
            data={
                "grant_type": "authorization_code",
                "code": _received_code,
                "redirect_uri": REDIRECT_URI,
                "client_id": "webapp-client",
                "client_secret": "webapp-secret",
                "code_verifier": code_verifier,
            },
        )

        if response.status_code != 200:
            print(f"{RED}Token exchange failed: {response.json()}{RESET}")
            return

        token_data = response.json()
        access_token = token_data["access_token"]
        print(f"  {GREEN}Access token received:{RESET}")
        print(f"    access_token: {access_token[:30]}...")
        print(f"    scope: {token_data['scope']}\n")

        # ── Step 7: Use the token ─────────────────────────────
        print(f"{CYAN}Step 7: Use the access token to call the resource server{RESET}")

        response = client.get(
            f"{RESOURCE_SERVER}/api/profile",
            headers={"Authorization": f"Bearer {access_token}"},
        )
        print(f"  {GREEN}/api/profile response:{RESET}")
        import json
        print(f"  {json.dumps(response.json(), indent=2)}\n")

        response = client.get(
            f"{RESOURCE_SERVER}/api/data",
            headers={"Authorization": f"Bearer {access_token}"},
        )
        print(f"  {GREEN}/api/data response:{RESET}")
        print(f"  {json.dumps(response.json(), indent=2)}\n")

    print(f"{BOLD}Key Takeaways:{RESET}")
    print(f"  - The app NEVER saw the user's password")
    print(f"  - The auth code was exchanged server-to-server (not in the browser)")
    print(f"  - PKCE prevented code interception attacks")
    print(f"  - The state parameter prevented CSRF attacks")
    print(f"  - Scopes limited the token to only read:profile and read:data")


if __name__ == "__main__":
    main()
