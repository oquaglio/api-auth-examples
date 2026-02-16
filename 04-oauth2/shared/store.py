"""
OAuth2 In-Memory Data Store
============================
Pre-seeded with test users and OAuth2 clients.

In production, this would be a database (PostgreSQL, etc.) or a dedicated
OAuth2 server (Keycloak, Auth0, Okta). We use in-memory storage so the
demo is self-contained with zero infrastructure.
"""

from passlib.hash import bcrypt

from .models import User, OAuthClient, AuthorizationCode, AccessToken

# ── Users (Resource Owners) ───────────────────────────────
users: dict[str, User] = {
    "alice": User(
        username="alice",
        password_hash=bcrypt.hash("password123"),
        email="alice@example.com",
        full_name="Alice Johnson",
    ),
    "bob": User(
        username="bob",
        password_hash=bcrypt.hash("secret456"),
        email="bob@example.com",
        full_name="Bob Smith",
    ),
}

# ── OAuth2 Clients (Applications) ─────────────────────────
clients: dict[str, OAuthClient] = {
    # A web application that uses the Authorization Code flow.
    # This is the most common type of OAuth2 client.
    "webapp-client": OAuthClient(
        client_id="webapp-client",
        client_secret="webapp-secret",
        client_name="Demo Web Application",
        redirect_uris=["http://localhost:8080/callback"],
        allowed_scopes=["read:profile", "read:data", "write:data"],
        allowed_grant_types=["authorization_code", "password"],
    ),
    # A backend service that uses Client Credentials flow.
    # This represents machine-to-machine communication — no user involved.
    "service-client": OAuthClient(
        client_id="service-client",
        client_secret="service-secret",
        client_name="Backend Service",
        redirect_uris=[],  # No redirects needed — no browser involved
        allowed_scopes=["read:data", "write:data"],
        allowed_grant_types=["client_credentials"],
    ),
}

# ── Token & Code Stores ───────────────────────────────────
# In production: Redis or a database table with TTL
authorization_codes: dict[str, AuthorizationCode] = {}
access_tokens: dict[str, AccessToken] = {}


def verify_user_password(username: str, password: str) -> User | None:
    """Verify a user's password and return the User if valid."""
    user = users.get(username)
    if user and bcrypt.verify(password, user.password_hash):
        return user
    return None


def get_client(client_id: str) -> OAuthClient | None:
    """Look up an OAuth2 client by client_id."""
    return clients.get(client_id)


def verify_client_credentials(client_id: str, client_secret: str) -> OAuthClient | None:
    """Authenticate a client using its client_id and client_secret."""
    client = clients.get(client_id)
    if client and client.client_secret == client_secret:
        return client
    return None


def save_authorization_code(code: AuthorizationCode) -> None:
    authorization_codes[code.code] = code


def get_authorization_code(code: str) -> AuthorizationCode | None:
    return authorization_codes.get(code)


def delete_authorization_code(code: str) -> None:
    authorization_codes.pop(code, None)


def save_access_token(token: AccessToken) -> None:
    access_tokens[token.token] = token


def get_access_token(token: str) -> AccessToken | None:
    return access_tokens.get(token)


def revoke_access_token(token: str) -> None:
    access_tokens.pop(token, None)
