# 04 — OAuth2

## What OAuth2 Is (and Isn't)

OAuth2 is an **authorization** framework, not an authentication framework. It answers "what can this app do?" not "who is this user?" (That's what OIDC adds — see demo 05).

The core problem OAuth2 solves: **How can a user grant a third-party application limited access to their data without sharing their password?**

Example: You want a photo-printing service to access your Google Photos. Without OAuth2, you'd give the printing service your Google password. With OAuth2, you authorize the printing service to read (but not delete) your photos — and Google handles the login.

## The Four OAuth2 Roles

```
┌──────────────────┐     ┌───────────────────────┐
│  Resource Owner   │     │  Client (Application)  │
│  (The User)       │     │  (Photo Printer App)   │
└────────┬─────────┘     └──────────┬────────────┘
         │                          │
         │  "Allow this app to      │  "Give me an access
         │   read your photos?"     │   token for photos"
         │                          │
┌────────▼──────────────────────────▼────────────┐
│           Authorization Server                  │
│           (Google Accounts)                     │
│  - Authenticates the user                       │
│  - Gets consent for requested scopes            │
│  - Issues access tokens                         │
└────────────────────┬───────────────────────────┘
                     │
                     │  "Here's a token with read:photos scope"
                     │
┌────────────────────▼───────────────────────────┐
│           Resource Server                       │
│           (Google Photos API)                   │
│  - Validates the access token                   │
│  - Enforces scope-based access                  │
└────────────────────────────────────────────────┘
```

## Quick Start

```bash
uv venv && source .venv/bin/activate
uv pip install -r requirements.txt

# Start both servers (auth + resource)
python run_servers.py             # Terminal 1

# Then run any demo in another terminal:
python client_credentials_demo.py # Simplest: machine-to-machine
python auth_code_flow_demo.py     # Most common: browser-based login
python password_grant_demo.py     # Deprecated: direct credentials
```

Swagger UI:
- Auth Server: http://localhost:9000/docs
- Resource Server: http://localhost:9001/docs

## Test Data

**Users (Resource Owners):**
| Username | Password | Email |
|----------|----------|-------|
| alice | password123 | alice@example.com |
| bob | secret456 | bob@example.com |

**OAuth2 Clients (Applications):**
| Client ID | Client Secret | Allowed Grants | Scopes |
|-----------|---------------|----------------|--------|
| webapp-client | webapp-secret | authorization_code, password | read:profile, read:data, write:data |
| service-client | service-secret | client_credentials | read:data, write:data |

## Files

| File | Purpose |
|------|---------|
| `shared/models.py` | Data models for User, OAuthClient, AuthorizationCode, AccessToken |
| `shared/store.py` | In-memory data store with pre-seeded test data |
| `auth_server.py` | Authorization Server: /authorize, /token, /introspect, /revoke |
| `resource_server.py` | Resource Server: protected API endpoints with scope enforcement |
| `client_credentials_demo.py` | Machine-to-machine flow (simplest) |
| `auth_code_flow_demo.py` | Authorization Code + PKCE (most secure, most common) |
| `password_grant_demo.py` | Direct credentials (deprecated — educational only) |
| `run_servers.py` | Starts both auth + resource servers |

## Grant Types Explained

### Authorization Code (+ PKCE) — The Standard Flow

```
User        Client App         Auth Server        Resource Server
 │              │                    │                    │
 │  Click       │                    │                    │
 │  "Login" ──► │                    │                    │
 │              │  302 Redirect ───► │                    │
 │              │  /authorize?       │                    │
 │              │  response_type=code│                    │
 │              │  &client_id=...    │                    │
 │              │  &redirect_uri=... │                    │
 │              │  &scope=...        │                    │
 │              │  &state=...        │                    │
 │              │  &code_challenge=..│                    │
 │  ◄───────────┘                    │                    │
 │              Login page           │                    │
 │  username/   ────────────────────►│                    │
 │  password                         │                    │
 │              302 Redirect         │                    │
 │  ◄────────────────────────────────│                    │
 │  callback?code=...&state=...      │                    │
 │  ───────────►│                    │                    │
 │              │  POST /token       │                    │
 │              │  code=...          │                    │
 │              │  code_verifier=... │                    │
 │              │  ─────────────────►│                    │
 │              │  {access_token}    │                    │
 │              │  ◄─────────────────│                    │
 │              │  GET /api/data     │                    │
 │              │  Bearer token ─────┼──────────────────► │
 │              │  {data}            │                    │
 │              │  ◄─────────────────┼────────────────────│
```

**When to use:** Web apps, mobile apps, SPAs, CLI tools — essentially everything.

### Client Credentials — Machine-to-Machine

```
Client (Service)         Auth Server           Resource Server
      │                       │                       │
      │  POST /token          │                       │
      │  grant_type=          │                       │
      │    client_credentials │                       │
      │  client_id=...        │                       │
      │  client_secret=...    │                       │
      │  ───────────────────► │                       │
      │                       │                       │
      │  {access_token}       │                       │
      │  ◄─────────────────── │                       │
      │                       │                       │
      │  GET /api/data                                │
      │  Bearer token ────────┼─────────────────────► │
      │  {data}               │                       │
      │  ◄────────────────────┼───────────────────────│
```

**When to use:** Backend-to-backend communication, cron jobs, microservices.

### Password Grant — DEPRECATED

The client sends the user's username and password directly. This breaks OAuth2's core principle (the client should never see the user's password). Removed in OAuth 2.1.

## Key Concepts

### Scopes
Scopes define what the token is allowed to do. Examples:
- `read:profile` — read user profile information
- `read:data` — read application data
- `write:data` — modify application data

The user sees the requested scopes on the consent page and can approve or deny.

### The `state` Parameter
Prevents CSRF attacks on the authorization endpoint:
1. Client generates a random string and includes it in the authorization URL
2. Auth server returns it unchanged in the redirect
3. Client verifies they match — if not, someone tampered with the flow

### PKCE (Proof Key for Code Exchange)
Prevents authorization code interception:
1. Client generates a random `code_verifier`
2. Sends `SHA256(code_verifier)` as `code_challenge` with the initial request
3. Sends the `code_verifier` when exchanging the code
4. Auth server verifies `SHA256(code_verifier) == stored_challenge`
5. An attacker who intercepts the code can't use it without the verifier

### Token Introspection
The resource server validates tokens by calling the auth server's `/introspect` endpoint. This is the standard way to validate opaque tokens when the auth and resource servers are separate systems.

## Pros
- **Delegated authorization** — users never share passwords with third-party apps
- **Fine-grained scopes** — limit what each token can do
- **Separation of concerns** — auth server handles login, resource server handles business logic
- **Industry standard** — RFC 6749, supported by every major platform
- **Revocable** — tokens can be revoked at the auth server

## Cons
- **Complex** — many moving parts, endpoints, and flows
- **Misconfiguration risk** — redirect URI validation, state checking, PKCE — miss any and you have a vulnerability
- **Not authentication** — OAuth2 alone doesn't tell you WHO the user is (that's OIDC)
- **Token management** — refresh tokens, token storage, expiry handling

## Weaknesses
- **Open redirect** — if redirect URIs aren't strictly validated, attackers can steal codes
- **Token leakage** — tokens in browser history, referer headers, server logs
- **Implicit flow** — deprecated because tokens were exposed in URL fragments
- **Mix-up attacks** — when a client talks to multiple auth servers
- **Client secret leakage** — mobile/SPA apps can't keep secrets; use PKCE instead

## OAuth 2.0 vs OAuth 2.1
OAuth 2.1 (in progress) simplifies and secures OAuth 2.0:
- Removes implicit grant
- Removes password grant
- Requires PKCE for all authorization code flows
- Requires exact redirect URI matching (no wildcards)
