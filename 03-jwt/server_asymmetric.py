"""
JWT Auth Server (Asymmetric — RS256)
=====================================
Demonstrates JWT authentication using RSA key pairs (RS256).

Key difference from HS256 (server.py):
- HS256: One shared secret key — used to both SIGN and VERIFY
- RS256: Key pair — private key SIGNS, public key VERIFIES

Why this matters:
- With HS256, every service that needs to verify tokens must have the secret key.
  If any service is compromised, an attacker can forge tokens.
- With RS256, only the auth server has the private key. Other services only need
  the public key to verify — they can never forge tokens.
- The public key can be distributed freely via a JWKS endpoint.

This is how real identity providers (Auth0, Okta, Google) work.
"""

import os
import json
import base64
from datetime import datetime, timedelta, timezone

import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi import Depends, FastAPI, HTTPException, status
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from passlib.hash import bcrypt

app = FastAPI(
    title="JWT Auth Demo (RS256)",
    description="Demonstrates JWT authentication with asymmetric signing (RSA-SHA256) and JWKS.",
)

security = HTTPBearer()

# ── RSA Key Pair Generation ────────────────────────────────
# In production, keys would be loaded from a secure store, not generated at startup.
# We generate them here so the demo is self-contained with zero configuration.
print("Generating RSA key pair (2048-bit)...")
_private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
_public_key = _private_key.public_key()

PRIVATE_KEY_PEM = _private_key.private_bytes(
    encoding=serialization.Encoding.PEM,
    format=serialization.PrivateFormat.PKCS8,
    encryption_algorithm=serialization.NoEncryption(),
)
PUBLIC_KEY_PEM = _public_key.public_bytes(
    encoding=serialization.Encoding.PEM,
    format=serialization.PublicFormat.SubjectPublicKeyInfo,
)

ALGORITHM = "RS256"
ISSUER = "jwt-demo-asymmetric"
KEY_ID = "demo-key-1"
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
    Validate a JWT using the PUBLIC key only.

    This is the key advantage of RS256: any service can verify tokens using
    the freely-available public key. Only the auth server needs the private key.
    """
    token = credentials.credentials
    try:
        payload = jwt.decode(
            token,
            PUBLIC_KEY_PEM,
            algorithms=[ALGORITHM],
            issuer=ISSUER,
            options={"require": ["exp", "iat", "sub", "iss"]},
        )
        return payload
    except jwt.ExpiredSignatureError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Token has expired",
        )
    except jwt.InvalidTokenError as e:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=f"Invalid token: {e}",
        )


@app.get("/.well-known/jwks.json")
def jwks_endpoint():
    """
    JSON Web Key Set (JWKS) endpoint.

    This is how other services discover the public keys needed to verify JWTs.
    Real identity providers (Google, Auth0, Okta) all expose this endpoint.

    The JWKS format (RFC 7517) provides:
    - The key type (RSA)
    - The public key components (n, e)
    - The key ID (kid) — used to match tokens to the right key during key rotation
    - The algorithm and usage (signature verification)
    """
    # Extract RSA public numbers for JWKS format
    public_numbers = _public_key.public_numbers()

    # Convert integers to Base64url-encoded bytes (JWKS format requirement)
    def int_to_base64url(n: int) -> str:
        byte_length = (n.bit_length() + 7) // 8
        n_bytes = n.to_bytes(byte_length, byteorder="big")
        return base64.urlsafe_b64encode(n_bytes).rstrip(b"=").decode()

    return {
        "keys": [
            {
                "kty": "RSA",
                "kid": KEY_ID,
                "use": "sig",
                "alg": "RS256",
                "n": int_to_base64url(public_numbers.n),
                "e": int_to_base64url(public_numbers.e),
            }
        ]
    }


@app.post("/login")
def login(username: str, password: str, expiry_minutes: int = DEFAULT_EXPIRY_MINUTES):
    """Authenticate and receive a JWT signed with the server's PRIVATE key."""
    user = USERS.get(username)
    if user is None or not bcrypt.verify(password, user["password_hash"]):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid credentials",
        )

    now = datetime.now(timezone.utc)

    payload = {
        "sub": username,
        "iss": ISSUER,
        "iat": now,
        "exp": now + timedelta(minutes=expiry_minutes),
        "role": user["role"],
        "username": username,
    }

    # Sign with the PRIVATE key. Only this server can do this.
    # The JWT header will include "kid" so verifiers know which key to use.
    token = jwt.encode(
        payload,
        PRIVATE_KEY_PEM,
        algorithm=ALGORITHM,
        headers={"kid": KEY_ID},
    )

    return {
        "access_token": token,
        "token_type": "bearer",
        "expires_in": expiry_minutes * 60,
        "note": "Signed with RS256. Verify with the public key from /.well-known/jwks.json",
    }


@app.get("/protected")
def protected_endpoint(claims: dict = Depends(validate_jwt)):
    return {
        "message": f"Hello, {claims['username']}! Verified with RS256.",
        "auth_method": "JWT (RS256)",
        "your_claims": claims,
    }


@app.get("/public-key")
def public_key_endpoint():
    """
    Returns the PEM-encoded public key directly.
    In practice, JWKS (/.well-known/jwks.json) is the standard way to distribute keys,
    but this endpoint is useful for understanding what the public key looks like.
    """
    return {
        "public_key_pem": PUBLIC_KEY_PEM.decode(),
        "note": "Anyone can use this key to VERIFY tokens, but only the server can SIGN them.",
    }


@app.get("/health")
def health():
    return {"status": "ok"}


if __name__ == "__main__":
    import uvicorn

    print("Starting JWT Auth server (RS256) on http://localhost:8004")
    print("Swagger UI available at http://localhost:8004/docs")
    print("JWKS endpoint: http://localhost:8004/.well-known/jwks.json")
    print("\nTest users: alice/password123 (admin), bob/secret456 (user)")
    uvicorn.run(app, host="0.0.0.0", port=8004)
