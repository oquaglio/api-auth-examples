"""
HTTP Basic Auth Server
======================
Demonstrates the simplest form of API authentication: HTTP Basic Authentication (RFC 7617).

How it works:
1. Client sends `Authorization: Basic <base64(username:password)>` header
2. Server decodes the Base64 string to extract username and password
3. Server validates credentials and returns the response (or 401)

Key points:
- Base64 is ENCODING, not encryption — anyone can decode it
- Credentials are sent with EVERY request (no session/token concept)
- The server responds with `WWW-Authenticate: Basic` on 401, which triggers browser login dialogs
- MUST be used over HTTPS in production, otherwise credentials are plaintext on the wire
"""

import secrets

from fastapi import Depends, FastAPI, HTTPException, status
from fastapi.security import HTTPBasic, HTTPBasicCredentials
from passlib.hash import bcrypt

app = FastAPI(
    title="HTTP Basic Auth Demo",
    description="Demonstrates HTTP Basic Authentication — the simplest API auth method.",
)

security = HTTPBasic()

# In-memory user store with bcrypt-hashed passwords.
# In production, this would be a database. Passwords are hashed so that even if
# the store is compromised, the raw passwords aren't exposed.
USERS = {
    "alice": bcrypt.hash("password123"),
    "bob": bcrypt.hash("secret456"),
}


def verify_credentials(
    credentials: HTTPBasicCredentials = Depends(security),
) -> str:
    """
    Validate the username and password from the Authorization header.

    Security note: We use `secrets.compare_digest()` instead of `==` to prevent
    timing attacks. A simple `==` comparison short-circuits on the first differing
    character, which leaks information about how many characters are correct.
    `compare_digest` always takes the same amount of time regardless of input.
    """
    # Check if user exists
    stored_hash = USERS.get(credentials.username)
    if stored_hash is None:
        # Even if user doesn't exist, we still do a dummy hash check
        # to prevent timing-based user enumeration
        bcrypt.hash("dummy")
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid credentials",
            # This header tells the client that Basic auth is required.
            # Browsers will show a native login dialog when they see this.
            headers={"WWW-Authenticate": "Basic"},
        )

    # Verify the password against the stored bcrypt hash
    if not bcrypt.verify(credentials.password, stored_hash):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid credentials",
            headers={"WWW-Authenticate": "Basic"},
        )

    return credentials.username


@app.get("/public")
def public_endpoint():
    """A public endpoint — no authentication required."""
    return {"message": "This is public. No credentials needed."}


@app.get("/protected")
def protected_endpoint(username: str = Depends(verify_credentials)):
    """
    A protected endpoint — requires valid Basic Auth credentials.

    The `verify_credentials` dependency automatically extracts and validates
    the Authorization header. If validation fails, a 401 is returned before
    this function body ever executes.
    """
    return {
        "message": f"Hello, {username}! You have access to the protected resource.",
        "auth_method": "HTTP Basic Auth",
    }


@app.get("/health")
def health():
    return {"status": "ok"}


if __name__ == "__main__":
    import uvicorn

    print("Starting HTTP Basic Auth server on http://localhost:8001")
    print("Swagger UI available at http://localhost:8001/docs")
    print("\nTest users: alice/password123, bob/secret456")
    uvicorn.run(app, host="0.0.0.0", port=8001)
