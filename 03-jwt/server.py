"""
JWT Auth Server (Symmetric — HS256)
====================================
Demonstrates JSON Web Token authentication using a shared secret (HMAC-SHA256).

How it works:
1. Client sends credentials to /login
2. Server creates a JWT containing claims (user info, expiry, etc.)
3. Server signs the JWT with a secret key using HMAC-SHA256
4. Client sends `Authorization: Bearer <jwt>` on subsequent requests
5. Server verifies the signature and checks claims (expiry, issuer, etc.)

Key insight: The JWT is SIGNED, not ENCRYPTED.
- Anyone can read the payload (it's just Base64)
- But only someone with the secret key can create a valid signature
- Tampering with the payload invalidates the signature

HS256 (this file) uses a shared secret — both the issuer and verifier need the same key.
See server_asymmetric.py for RS256, where only the issuer has the private key.
"""

import os
from datetime import datetime, timedelta, timezone

import jwt
from fastapi import Depends, FastAPI, HTTPException, status
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from passlib.hash import bcrypt

app = FastAPI(
    title="JWT Auth Demo (HS256)",
    description="Demonstrates JWT authentication with symmetric signing (HMAC-SHA256).",
)

security = HTTPBearer()

# ── Configuration ──────────────────────────────────────────
# In production, this would come from a secrets manager, never hardcoded.
SECRET_KEY = os.environ.get("JWT_SECRET_KEY", "super-secret-key-change-in-production")
ALGORITHM = "HS256"
ISSUER = "jwt-demo-server"
DEFAULT_EXPIRY_MINUTES = 30

# ── User store ─────────────────────────────────────────────
USERS = {
    "alice": {"password_hash": bcrypt.hash("password123"), "role": "admin"},
    "bob": {"password_hash": bcrypt.hash("secret456"), "role": "user"},
}


def validate_jwt(
    credentials: HTTPAuthorizationCredentials = Depends(security),
) -> dict:
    """
    Validate a JWT from the Authorization header.

    Unlike bearer token validation (which does a store lookup), JWT validation
    is purely cryptographic — we verify the signature and check the claims.
    No database or store lookup is needed. This is what makes JWTs "stateless."

    IMPORTANT: Always specify the `algorithms` parameter to prevent algorithm
    confusion attacks (where an attacker changes the header to "alg": "none").
    """
    token = credentials.credentials
    try:
        payload = jwt.decode(
            token,
            SECRET_KEY,
            algorithms=[ALGORITHM],  # MUST whitelist — prevents alg confusion attacks
            issuer=ISSUER,           # Verify the token was issued by us
            options={"require": ["exp", "iat", "sub", "iss"]},
        )
        return payload
    except jwt.ExpiredSignatureError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Token has expired. Please login again.",
        )
    except jwt.InvalidTokenError as e:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=f"Invalid token: {e}",
        )


@app.post("/login")
def login(username: str, password: str, expiry_minutes: float = DEFAULT_EXPIRY_MINUTES):
    """
    Authenticate and receive a JWT.

    The `expiry_minutes` parameter lets you experiment with token lifetimes.
    Try setting it to 0.1 (6 seconds) and then running expiry_demo.py.
    """
    user = USERS.get(username)
    if user is None or not bcrypt.verify(password, user["password_hash"]):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid credentials",
        )

    now = datetime.now(timezone.utc)

    # JWT "claims" — the data embedded in the token
    # Standard claims (registered): sub, exp, iat, iss, aud, nbf, jti
    # Custom claims: role, username (anything you want)
    payload = {
        "sub": username,                                      # Subject: who the token is about
        "iss": ISSUER,                                        # Issuer: who created the token
        "iat": now,                                           # Issued At: when it was created
        "exp": now + timedelta(minutes=expiry_minutes),       # Expiration: when it becomes invalid
        "role": user["role"],                                 # Custom claim: user's role
        "username": username,                                 # Custom claim: for convenience
    }

    # Sign the token. jwt.encode() does three things:
    # 1. Creates the header: {"alg": "HS256", "typ": "JWT"}
    # 2. Creates the payload from our claims dict
    # 3. Signs header + payload with the secret key
    token = jwt.encode(payload, SECRET_KEY, algorithm=ALGORITHM)

    return {
        "access_token": token,
        "token_type": "bearer",
        "expires_in": expiry_minutes * 60,
        "note": "This JWT is SIGNED, not encrypted. Decode it at jwt.io to see the payload!",
    }


@app.get("/protected")
def protected_endpoint(claims: dict = Depends(validate_jwt)):
    """Access a protected resource. The JWT claims are available as a dict."""
    return {
        "message": f"Hello, {claims['username']}! Role: {claims['role']}",
        "auth_method": "JWT (HS256)",
        "your_claims": claims,
    }


@app.get("/admin")
def admin_endpoint(claims: dict = Depends(validate_jwt)):
    """
    An admin-only endpoint.
    Demonstrates role-based access control using JWT custom claims.
    """
    if claims.get("role") != "admin":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Admin access required. Your role: {claims.get('role')}",
        )
    return {
        "message": "Welcome to the admin area!",
        "admin_data": {"users_count": len(USERS), "server": "jwt-demo"},
    }


@app.get("/health")
def health():
    return {"status": "ok"}


if __name__ == "__main__":
    import uvicorn

    print("Starting JWT Auth server (HS256) on http://localhost:8003")
    print("Swagger UI available at http://localhost:8003/docs")
    print("\nTest users: alice/password123 (admin), bob/secret456 (user)")
    uvicorn.run(app, host="0.0.0.0", port=8003)
