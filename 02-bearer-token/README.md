# 02 — Bearer Token Authentication

## How It Works

Bearer token auth separates **authentication** (proving who you are) from **authorization** (using a token to access resources). Defined in [RFC 6750](https://datatracker.ietf.org/doc/html/rfc6750).

```
Client                                  Server
  │                                       │
  │  POST /login                          │
  │  body: {username, password}           │
  │ ────────────────────────────────────► │
  │                                       │  1. Validate credentials
  │  200 OK                               │  2. Generate random token
  │  {"access_token": "abc123..."}        │  3. Store token → user mapping
  │ ◄──────────────────────────────────── │
  │                                       │
  │  GET /protected                       │
  │  Authorization: Bearer abc123...      │
  │ ────────────────────────────────────► │
  │                                       │  4. Look up token in store
  │  200 OK                               │  5. Return protected data
  │ ◄──────────────────────────────────── │
  │                                       │
  │  POST /logout                         │
  │  Authorization: Bearer abc123...      │
  │ ────────────────────────────────────► │
  │                                       │  6. Delete token from store
  │  200 OK                               │
  │ ◄──────────────────────────────────── │
```

The key insight: after login, the password is never sent again. The token acts as a "ticket" — whoever holds it gets access (hence "bearer").

## Quick Start

```bash
uv venv && source .venv/bin/activate
uv pip install -r requirements.txt
python server.py              # Terminal 1
python client.py              # Terminal 2 — full lifecycle demo
python revocation_demo.py     # See instant token revocation in action
```

Interactive Swagger UI: http://localhost:8002/docs

## Test Users

| Username | Password |
|----------|----------|
| alice | password123 |
| bob | secret456 |

## Files

| File | Purpose |
|------|---------|
| `server.py` | Token issuance, validation, and revocation with in-memory store |
| `client.py` | Full lifecycle: login → use → check store → logout → fail |
| `revocation_demo.py` | Simulates compromised token being revoked instantly |

## Key Concepts

### Opaque Tokens
The token is a random string (`secrets.token_urlsafe(32)`) with no embedded data. It means nothing on its own — the server must look it up in a store (dict, database, Redis) to know which user it belongs to.

### Server-Side State
Every active token lives in the server's memory/database. This is the fundamental trade-off:
- **Pro**: Instant revocation — delete the token, it's dead
- **Con**: Every request requires a store lookup — can become a bottleneck at scale
- **Con**: Store must be shared across server instances (sticky sessions, shared DB, Redis)

### "Bearer" Semantics
The name "bearer" means the token grants access to whoever possesses it — no additional proof of identity is required. If an attacker steals the token, they have full access until it's revoked. This is why tokens should:
- Have a short expiry time
- Be transmitted only over HTTPS
- Be stored securely on the client (HttpOnly cookies, not localStorage)

## Pros
- Credentials sent only once (at login)
- Instant revocation — server controls token validity
- Simple to implement and understand
- Server can track all active sessions (audit, force logout)
- Token can have server-enforced expiry

## Cons
- **Stateful** — server must store and look up every token on every request
- Requires shared storage in distributed systems (Redis, database)
- Token lookup on every request adds latency
- No embedded information — server must look up user details separately

## Weaknesses
- **Token theft** — bearer tokens grant full access to whoever holds them
- **No built-in scope/permissions** — must be implemented separately
- **Server-side store is a single point of failure** — if the store goes down, all tokens are invalid
- **Scaling challenges** — token store must be accessible to all server instances

## Bearer Token vs JWT

| Feature | Bearer Token (opaque) | JWT (self-contained) |
|---------|----------------------|---------------------|
| Server state | Required (token store) | Not required |
| Revocation | Instant (delete from store) | Difficult (wait for expiry) |
| Validation | Store lookup per request | Signature verification (no DB) |
| Embedded data | None | Claims in payload |
| Scalability | Limited by store | Excellent (stateless) |
| Token size | Small (~43 chars) | Large (hundreds of chars) |

## When to Use
- Simple web applications with a single server
- When instant revocation is critical (banking, healthcare)
- When you need to track/audit all active sessions
- When the server already has a session store (Redis, database)

## When NOT to Use
- High-scale microservices (prefer JWT for stateless validation)
- When you can't afford per-request store lookups
- When tokens need to carry data (claims, roles, permissions)
