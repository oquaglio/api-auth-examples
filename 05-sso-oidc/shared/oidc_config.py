"""
OIDC Configuration
==================
Generates RSA keys and provides OIDC discovery + JWKS configuration.

In a real OIDC provider, keys would be loaded from a secure vault.
We generate them at import time so the demo is self-contained.
"""

import base64

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

# ── RSA Key Pair ───────────────────────────────────────────
# Used to sign ID tokens. The public key is served via the JWKS endpoint
# so Service Providers can verify tokens without sharing a secret.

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

KEY_ID = "idp-key-1"
ISSUER = "http://localhost:10000"
ALGORITHM = "RS256"


def get_jwks() -> dict:
    """
    Build a JWKS (JSON Web Key Set) document from the RSA public key.
    Service Providers fetch this to verify ID token signatures.
    """
    public_numbers = _public_key.public_numbers()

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
                "alg": ALGORITHM,
                "n": int_to_base64url(public_numbers.n),
                "e": int_to_base64url(public_numbers.e),
            }
        ]
    }


def get_discovery_document() -> dict:
    """
    OIDC Discovery document served at /.well-known/openid-configuration.

    This is how Service Providers auto-discover the IdP's endpoints.
    Real IdPs (Google, Okta, Azure AD) all serve this document.
    Try: https://accounts.google.com/.well-known/openid-configuration
    """
    return {
        "issuer": ISSUER,
        "authorization_endpoint": f"{ISSUER}/authorize",
        "token_endpoint": f"{ISSUER}/token",
        "userinfo_endpoint": f"{ISSUER}/userinfo",
        "jwks_uri": f"{ISSUER}/.well-known/jwks.json",
        "end_session_endpoint": f"{ISSUER}/logout",
        "scopes_supported": ["openid", "profile", "email"],
        "response_types_supported": ["code"],
        "grant_types_supported": ["authorization_code"],
        "subject_types_supported": ["public"],
        "id_token_signing_alg_values_supported": [ALGORITHM],
        "token_endpoint_auth_methods_supported": ["client_secret_post"],
    }
