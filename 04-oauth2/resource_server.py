"""
OAuth2 Resource Server
=======================
The protected API that validates access tokens and enforces scopes.

In OAuth2, the Resource Server is separate from the Authorization Server.
When it receives a request with a bearer token, it calls the auth server's
/introspect endpoint to verify the token and check its scopes.

This separation of concerns is a key OAuth2 principle:
- Auth server: handles login, consent, token issuance
- Resource server: handles business logic, enforces access control
"""

import httpx
from fastapi import Depends, FastAPI, HTTPException, status
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials

app = FastAPI(
    title="OAuth2 Resource Server",
    description="Protected API that validates tokens via the authorization server's introspection endpoint.",
)

security = HTTPBearer()

AUTH_SERVER_INTROSPECT_URL = "http://localhost:9000/introspect"


async def validate_token(
    credentials: HTTPAuthorizationCredentials = Depends(security),
) -> dict:
    """
    Validate the access token by calling the auth server's introspection endpoint.

    This is the standard way for resource servers to validate opaque tokens:
    1. Extract the token from the Authorization header
    2. Send it to the auth server's /introspect endpoint
    3. The auth server returns {active: true/false, scope, username, ...}

    Alternative approach: If the auth server issues JWTs instead of opaque tokens,
    the resource server can validate them locally using the auth server's public key
    (from its JWKS endpoint). This avoids the introspection call but loses instant
    revocation capability.
    """
    token = credentials.credentials

    async with httpx.AsyncClient() as client:
        response = await client.post(
            AUTH_SERVER_INTROSPECT_URL,
            data={"token": token},
        )

    if response.status_code != 200:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Unable to reach authorization server",
        )

    token_info = response.json()

    if not token_info.get("active"):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Token is not active",
            headers={"WWW-Authenticate": "Bearer"},
        )

    return token_info


def require_scope(required_scope: str):
    """
    Dependency factory that checks if the token has a specific scope.

    Scopes are the OAuth2 mechanism for fine-grained permissions:
    - read:profile — can read user profile
    - read:data — can read application data
    - write:data — can modify application data

    A token only has the scopes that were requested during authorization
    AND approved by the user.
    """
    async def _check_scope(
        token_info: dict = Depends(validate_token),
    ) -> dict:
        token_scopes = token_info.get("scope", "").split()
        if required_scope not in token_scopes:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Insufficient scope. Required: {required_scope}, "
                       f"Token has: {token_info.get('scope')}",
            )
        return token_info
    return _check_scope


# ── Protected Endpoints ────────────────────────────────────

@app.get("/api/profile")
async def get_profile(token_info: dict = Depends(require_scope("read:profile"))):
    """
    Returns user profile. Requires `read:profile` scope.
    Only available when a user is involved (not client_credentials).
    """
    username = token_info.get("username")
    if not username:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="This endpoint requires a user context (not available with client_credentials)",
        )

    # In a real app, this would query a database
    return {
        "username": username,
        "email": f"{username}@example.com",
        "scope_used": "read:profile",
        "auth_method": "OAuth2",
    }


@app.get("/api/data")
async def get_data(token_info: dict = Depends(require_scope("read:data"))):
    """
    Returns application data. Requires `read:data` scope.
    Available for both user tokens and client_credentials tokens.
    """
    return {
        "items": [
            {"id": 1, "name": "Widget A", "value": 42},
            {"id": 2, "name": "Widget B", "value": 73},
            {"id": 3, "name": "Widget C", "value": 19},
        ],
        "accessed_by": token_info.get("username") or f"client:{token_info.get('client_id')}",
        "scope_used": "read:data",
        "auth_method": "OAuth2",
    }


@app.get("/health")
def health():
    return {"status": "ok"}


if __name__ == "__main__":
    import uvicorn

    print("Starting OAuth2 Resource Server on http://localhost:9001")
    print("Swagger UI available at http://localhost:9001/docs")
    print("\nThis server validates tokens by calling the auth server at:")
    print(f"  {AUTH_SERVER_INTROSPECT_URL}")
    print("\nMake sure the auth server is running first (python auth_server.py)")
    uvicorn.run(app, host="0.0.0.0", port=9001)
