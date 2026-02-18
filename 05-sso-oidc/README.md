# 05 — Single Sign-On (SSO) with OpenID Connect

## What is SSO?

Single Sign-On means: **log in once, access multiple applications**. Instead of each app managing its own usernames and passwords, they all delegate authentication to a central Identity Provider (IdP).

You use SSO every day:
- "Sign in with Google" across Gmail, YouTube, Google Docs
- Corporate logins — one set of credentials for Slack, Jira, GitHub, email
- "Login with GitHub/Microsoft/Apple" on third-party sites

## How OIDC Enables SSO

OpenID Connect (OIDC) is an identity layer built on top of OAuth2. While OAuth2 answers "what can this app do?", OIDC answers "**who is this user?**"

```
User         Email App (SP 1)       Identity Provider       Calendar App (SP 2)
 │                │                        │                        │
 │  Visit app     │                        │                        │
 │ ─────────────► │                        │                        │
 │                │  Redirect to IdP       │                        │
 │ ◄──────────────│──────────────────────► │                        │
 │                │                        │                        │
 │  Login page    │                        │                        │
 │ ◄───────────────────────────────────────│                        │
 │  username/pwd  │                        │                        │
 │ ────────────────────────────────────────►│                        │
 │                │                        │  Create IdP session    │
 │                │  Redirect + code       │  (cookie)              │
 │ ◄───────────────────────────────────────│                        │
 │ ─────────────► │                        │                        │
 │                │  Exchange code         │                        │
 │                │  for id_token ────────►│                        │
 │                │  ◄────────────────────│                        │
 │  Logged in!    │                        │                        │
 │ ◄──────────────│                        │                        │
 │                │                        │                        │
 │  Visit app 2   │                        │                        │
 │ ────────────────────────────────────────────────────────────────►│
 │                │                        │  Redirect to IdP      │
 │ ◄───────────────────────────────────────────────────────────────│
 │ ─────────────────────────────────────► │                        │
 │                │                        │  IdP session exists!  │
 │                │                        │  NO LOGIN NEEDED      │
 │  Consent page (not login!)             │                        │
 │ ◄──────────────────────────────────────│                        │
 │  "Allow"       │                        │                        │
 │ ───────────────────────────────────────►│                        │
 │                │                        │  Redirect + code      │
 │ ◄──────────────────────────────────────────────────────────────│
 │ ────────────────────────────────────────────────────────────────►│
 │                │                        │  Exchange code        │
 │                │                        │  ◄────────────────────│
 │                │                        │  ────────────────────►│
 │  Logged in!    │                        │                        │
 │  (no password!)│                        │                        │
 │ ◄──────────────────────────────────────────────────────────────│
```

The key: the IdP sets a **session cookie** when the user first logs in. When a second app redirects to the IdP, the cookie is already there — the IdP skips the login page and goes straight to consent.

## Quick Start

```bash
uv sync

# Start all three servers
uv run python run_servers.py      # Terminal 1

# Then in your browser:
# 1. Open http://localhost:10001 (Email App)
# 2. Click "Sign in with SSO" — log in as alice/password123
# 3. Open http://localhost:10002 (Calendar App)
# 4. Click "Sign in with SSO" — you're logged in WITHOUT entering a password!
```

## Test Users

| Username | Password | Email |
|----------|----------|-------|
| alice | password123 | alice@example.com |
| bob | secret456 | bob@example.com |

## Ports

| Server | Port | Purpose |
|--------|------|---------|
| Identity Provider | 10000 | OIDC IdP — handles login, issues ID tokens |
| Email App (SP 1) | 10001 | First application — log in here first |
| Calendar App (SP 2) | 10002 | Second application — SSO logs you in automatically |

## Files

| File | Purpose |
|------|---------|
| `identity_provider.py` | OIDC IdP with discovery, JWKS, authorize, token, userinfo, logout |
| `service_provider_app1.py` | "Email App" — uses SSO login via the IdP |
| `service_provider_app2.py` | "Calendar App" — demonstrates the SSO experience |
| `run_servers.py` | Starts all three servers |
| `shared/oidc_config.py` | RSA keys, OIDC discovery document, JWKS generation |
| `templates/login.html` | IdP login page (shown when no SSO session exists) |
| `templates/consent.html` | IdP consent page (shown when SSO session exists) |

## Key Concepts

### The ID Token
The core OIDC addition to OAuth2. It's a JWT that contains identity claims:
```json
{
  "iss": "http://localhost:10000",     // Who issued this token
  "sub": "user-001",                   // Unique user identifier
  "aud": "email-app",                  // Which app this is for
  "exp": 1700000000,                   // Expiration
  "iat": 1699999000,                   // Issued at
  "auth_time": 1699999000,             // When user actually logged in
  "nonce": "abc123",                   // Replay protection
  "name": "Alice Johnson",            // Profile claim
  "email": "alice@example.com"         // Email claim
}
```

**ID token vs Access token:**
- ID token: tells the app WHO the user is (authentication)
- Access token: tells the API WHAT the app can do (authorization)

### OIDC Discovery
The IdP serves `/.well-known/openid-configuration` — a JSON document that lists all endpoints. Service Providers only need to know the IdP's base URL; they auto-discover everything else.

### SSO Session Management
Three levels of sessions are involved:
1. **IdP session** — cookie at the IdP domain; enables SSO across apps
2. **App session** — cookie at each SP; tracks login state within the app
3. **Tokens** — ID token + access token; carry identity claims and API permissions

### Single Logout (SLO)
When a user logs out from one app, the app can redirect to the IdP's `/logout` endpoint. This destroys the IdP session, so the next time any app tries SSO, the user will have to log in again.

## OIDC vs SAML

| Feature | OIDC | SAML |
|---------|------|------|
| Data format | JSON + JWT | XML |
| Transport | REST / HTTP redirects | SOAP / HTTP POST |
| Complexity | Lower | Higher |
| Best for | Modern apps, APIs, mobile | Enterprise, legacy systems |
| Token | ID Token (JWT) | SAML Assertion (XML) |
| Discovery | `.well-known/openid-configuration` | SAML Metadata XML |
| Adoption | Growing (Google, GitHub, etc.) | Established (enterprise) |

This demo uses OIDC because it's simpler, uses familiar JSON/JWT formats, and builds on the OAuth2 concepts from demo 04.

## Pros
- **One set of credentials** — users only remember one password
- **Centralized user management** — add/remove users in one place
- **Better security** — one IdP to harden instead of N apps
- **Better UX** — seamless navigation between apps without re-login
- **Standardized** — OIDC is widely supported by IdPs and libraries

## Cons
- **Single point of failure** — if the IdP goes down, no one can log in anywhere
- **Complexity** — multiple servers, token flows, key management
- **Vendor lock-in risk** — migrating between IdPs can be painful
- **Session management complexity** — coordinating sessions across apps

## Weaknesses
- **IdP compromise = everything compromised** — one breach exposes all apps
- **Session hijacking** — stealing the IdP session cookie grants access to all apps
- **Redirect URI attacks** — if an app's redirect URI isn't validated, codes can be stolen
- **Token replay** — stolen ID tokens can be replayed (nonce helps prevent this)

## Real-World IdPs
In production, you'd use an existing IdP instead of building your own:
- **Okta** / **Auth0** — SaaS identity platforms
- **Keycloak** — open-source IdP (self-hosted)
- **Azure AD** / **Entra ID** — Microsoft's identity platform
- **Google Identity** — "Sign in with Google"
- **AWS Cognito** — AWS-native identity service
