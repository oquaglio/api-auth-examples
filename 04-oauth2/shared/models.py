"""
OAuth2 Data Models
==================
Defines the four core OAuth2 entities and their relationships.

OAuth2 has four roles:
1. Resource Owner — the user who owns the data
2. Client — the application requesting access on behalf of the user
3. Authorization Server — issues tokens after authenticating the user
4. Resource Server — the API that holds the protected data
"""

from dataclasses import dataclass, field
from datetime import datetime


@dataclass
class User:
    """Resource Owner — the person who owns the protected data."""
    username: str
    password_hash: str
    email: str
    full_name: str


@dataclass
class OAuthClient:
    """
    An application registered with the authorization server.

    In OAuth2, every application (client) must be registered beforehand.
    It receives a client_id (public) and client_secret (private).
    Think of it like the application's own "username and password."

    - `redirect_uris`: Where the auth server can send the user back after login.
      This MUST be validated to prevent authorization code interception attacks.
    - `allowed_scopes`: What permissions this client can request.
    - `allowed_grant_types`: Which OAuth2 flows this client can use.
    """
    client_id: str
    client_secret: str
    client_name: str
    redirect_uris: list[str]
    allowed_scopes: list[str]
    allowed_grant_types: list[str]


@dataclass
class AuthorizationCode:
    """
    A short-lived code exchanged for an access token (Authorization Code flow).

    This is the "ticket" the user gets after logging in at the auth server.
    The client then exchanges this ticket for an actual access token.
    The code is single-use and expires quickly (typically 30-60 seconds).
    """
    code: str
    client_id: str
    username: str
    redirect_uri: str
    scope: str
    expires_at: datetime
    code_challenge: str | None = None        # PKCE: stored challenge
    code_challenge_method: str | None = None  # PKCE: "S256" or "plain"


@dataclass
class AccessToken:
    """
    The token that grants access to protected resources.

    - `scope`: What the token is allowed to do (e.g., "read:profile read:data")
    - `token_type`: Always "Bearer" in practice
    """
    token: str
    client_id: str
    username: str | None  # None for client_credentials grant (no user involved)
    scope: str
    expires_at: datetime
    token_type: str = "bearer"
