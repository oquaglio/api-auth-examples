"""
Bearer Token Auth Server
========================
Demonstrates bearer token authentication (RFC 6750).

How it works:
1. Client sends username/password to /login
2. Server validates credentials and returns an opaque token
3. Client sends `Authorization: Bearer <token>` on subsequent requests
4. Server looks up the token in its store to validate it
5. Client can revoke the token via /logout

Key differences from Basic Auth:
- Credentials are only sent ONCE (at login), not with every request
- The token is opaque — it has no meaning outside the server's store
- Tokens can be revoked immediately (server deletes from store)
- Server must maintain state (the token store) — this is the trade-off

Key difference from JWT:
- Bearer tokens are opaque (random strings) — the server must look them up
- JWTs are self-contained — the server can validate them without a lookup
- Bearer tokens are instantly revocable — JWTs are not (until they expire)
"""

import secrets
from datetime import datetime, timedelta, timezone
from dataclasses import dataclass

from fastapi import Depends, FastAPI, HTTPException, status
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from passlib.hash import bcrypt

app = FastAPI(
    title="Bearer Token Auth Demo",
    description="Demonstrates opaque bearer token authentication with login, protected access, and logout.",
)

security = HTTPBearer()

# ── User store ─────────────────────────────────────────────
USERS = {
    "alice": bcrypt.hash("password123"),
    "bob": bcrypt.hash("secret456"),
}

# ── Token store (server-side state) ───────────────────────
# This is the key distinction: the server must track every active token.
# In production this would be Redis, a database table, etc.
TOKEN_EXPIRY_MINUTES = 30


@dataclass
class TokenInfo:
    username: str
    created_at: datetime
    expires_at: datetime


# Maps token string → TokenInfo
token_store: dict[str, TokenInfo] = {}


def validate_token(
    credentials: HTTPAuthorizationCredentials = Depends(security),
) -> str:
    """
    Look up the bearer token in the server's token store.

    This is fundamentally different from JWT validation:
    - Bearer token: requires a database/store lookup on EVERY request
    - JWT: can be validated purely by checking the signature (no lookup needed)

    The trade-off is that bearer tokens can be revoked instantly (delete from store),
    while JWTs remain valid until they expire.
    """
    token = credentials.credentials
    token_info = token_store.get(token)

    if token_info is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired token",
            headers={"WWW-Authenticate": "Bearer"},
        )

    # Check expiration
    if datetime.now(timezone.utc) > token_info.expires_at:
        # Clean up expired token
        del token_store[token]
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Token has expired",
            headers={"WWW-Authenticate": "Bearer"},
        )

    return token_info.username


@app.post("/login")
def login(username: str, password: str):
    """
    Authenticate with username/password and receive a bearer token.

    This is the only time credentials are sent. After this, the client
    uses the returned token for all subsequent requests.
    """
    stored_hash = USERS.get(username)
    if stored_hash is None or not bcrypt.verify(password, stored_hash):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid credentials",
        )

    # Generate an opaque token — a cryptographically random string.
    # `secrets.token_urlsafe(32)` produces 256 bits of entropy,
    # which is impossible to guess or brute-force.
    token = secrets.token_urlsafe(32)

    now = datetime.now(timezone.utc)
    token_store[token] = TokenInfo(
        username=username,
        created_at=now,
        expires_at=now + timedelta(minutes=TOKEN_EXPIRY_MINUTES),
    )

    return {
        "access_token": token,
        "token_type": "bearer",
        "expires_in": TOKEN_EXPIRY_MINUTES * 60,
        "message": "Use this token in the Authorization header: Bearer <token>",
    }


@app.get("/protected")
def protected_endpoint(username: str = Depends(validate_token)):
    """Access a protected resource using a bearer token."""
    return {
        "message": f"Hello, {username}! You accessed the protected resource.",
        "auth_method": "Bearer Token",
    }


@app.post("/logout")
def logout(credentials: HTTPAuthorizationCredentials = Depends(security)):
    """
    Revoke (invalidate) a bearer token.

    This is a key advantage of server-side token stores: revocation is instant.
    The moment we delete the token from our store, it can never be used again.

    Compare this with JWTs: since JWTs are self-contained and validated by their
    signature alone, the server has no simple way to revoke them before expiry.
    """
    token = credentials.credentials
    if token in token_store:
        del token_store[token]
        return {"message": "Token revoked successfully. It can no longer be used."}
    raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Token not found")


@app.get("/active-tokens")
def active_tokens():
    """
    (Debug endpoint) Shows how many tokens are active in the store.
    In production, you'd never expose this — it's here for educational purposes.
    """
    return {
        "active_token_count": len(token_store),
        "note": "Each token requires server-side storage. This is the scalability trade-off.",
    }


@app.get("/health")
def health():
    return {"status": "ok"}


if __name__ == "__main__":
    import uvicorn

    print("Starting Bearer Token Auth server on http://localhost:8002")
    print("Swagger UI available at http://localhost:8002/docs")
    print("\nTest users: alice/password123, bob/secret456")
    print(f"Token expiry: {TOKEN_EXPIRY_MINUTES} minutes")
    uvicorn.run(app, host="0.0.0.0", port=8002)
