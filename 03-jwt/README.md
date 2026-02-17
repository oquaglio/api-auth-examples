# 03 — JSON Web Token (JWT) Authentication

## How It Works

A JWT is a self-contained token that carries its own claims (data) and a cryptographic signature. Defined in [RFC 7519](https://datatracker.ietf.org/doc/html/rfc7519).

### JWT Structure

A JWT has three Base64url-encoded parts separated by dots:

```
eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhbGljZSJ9.4K5s3GBqH1MFkgRvz
|---- Header ----|  |---- Payload ----|  |--- Signature ---|
```

**Header** — Algorithm and token type:
```json
{"alg": "HS256", "typ": "JWT"}
```

**Payload** — Claims (the actual data):
```json
{
  "sub": "alice",
  "role": "admin",
  "iss": "jwt-demo-server",
  "exp": 1700000000,
  "iat": 1699999000
}
```

**Signature** — Cryptographic proof of integrity:
```
HMACSHA256(base64url(header) + "." + base64url(payload), secret_key)
```

### Validation Flow

```
Client                                  Server
  │                                       │
  │  POST /login                          │
  │  {username, password}                 │
  │ ────────────────────────────────────► │
  │                                       │  1. Validate credentials
  │  200 OK                               │  2. Create claims (sub, exp, role...)
  │  {"access_token": "eyJhbG..."}        │  3. Sign with secret key
  │ ◄──────────────────────────────────── │
  │                                       │
  │  GET /protected                       │
  │  Authorization: Bearer eyJhbG...      │
  │ ────────────────────────────────────► │
  │                                       │  4. Decode header + payload
  │  200 OK                               │  5. Verify signature (NO DB lookup)
  │  {"message": "Hello, alice!"}         │  6. Check exp, iss, etc.
  │ ◄──────────────────────────────────── │
```

Step 5 is the key difference from bearer tokens: **no database lookup needed**.

## Quick Start

```bash
uv venv && source .venv/bin/activate
uv pip install -r requirements.txt

# Symmetric signing (HS256) — shared secret
python server.py              # Terminal 1 (port 8003)
python client.py              # Terminal 2

# Asymmetric signing (RS256) — key pair
python server_asymmetric.py   # Terminal 1 (port 8004)

# Educational demos (run while server.py is running)
python decode_demo.py         # Prove JWTs are NOT encrypted
python expiry_demo.py         # Watch a token expire in real-time
python tamper_demo.py         # Try to forge a token (and fail)
```

## Test Users

| Username | Password | Role |
|----------|----------|------|
| alice | password123 | admin |
| bob | secret456 | user |

## Files

| File | Purpose |
|------|---------|
| `server.py` | HS256 JWT server — symmetric signing with shared secret |
| `server_asymmetric.py` | RS256 JWT server — asymmetric signing with RSA key pair + JWKS |
| `client.py` | Login, access protected/admin endpoints, role-based access |
| `decode_demo.py` | Decode a JWT without the secret key — proves payload is readable |
| `expiry_demo.py` | Get a 6-second token, use it, wait, watch it get rejected |
| `tamper_demo.py` | Modify the payload and see the signature check fail; "alg: none" attack |

## Key Concepts

### Signed != Encrypted
The #1 misconception about JWTs. The payload is just Base64-encoded — anyone can read it. `decode_demo.py` proves this. **Never put sensitive data (passwords, credit cards, SSNs) in a JWT payload.** If you need encrypted tokens, use JWE (JSON Web Encryption).

### HS256 vs RS256

| | HS256 (symmetric) | RS256 (asymmetric) |
|---|---|---|
| Key | One shared secret | Public + private key pair |
| Who can sign | Anyone with the secret | Only the private key holder |
| Who can verify | Anyone with the secret | Anyone with the public key |
| Key distribution | Secret must be shared carefully | Public key can be distributed freely |
| Best for | Single-server applications | Microservices, third-party verification |
| Risk | Any verifier can forge tokens | Private key compromise only affects issuer |

### Standard Claims
| Claim | Name | Purpose |
|-------|------|---------|
| `sub` | Subject | Who the token is about (user ID) |
| `iss` | Issuer | Who created the token |
| `aud` | Audience | Who the token is intended for |
| `exp` | Expiration | When the token expires (Unix timestamp) |
| `nbf` | Not Before | Token is not valid before this time |
| `iat` | Issued At | When the token was created |
| `jti` | JWT ID | Unique identifier for the token |

### JWKS (JSON Web Key Set)
`server_asymmetric.py` exposes a `/.well-known/jwks.json` endpoint. This is the standard way for services to discover public keys for JWT verification. Real identity providers (Google, Auth0, Okta) all provide JWKS endpoints.

### The "alg: none" Attack
Early JWT libraries trusted the `alg` field in the token header. An attacker could change it to `"none"` and strip the signature, bypassing verification entirely. The fix: **always whitelist algorithms** in `jwt.decode()`:
```python
# VULNERABLE — trusts whatever alg is in the header:
jwt.decode(token, secret)

# SAFE — only accepts HS256:
jwt.decode(token, secret, algorithms=["HS256"])
```

## Pros
- **Stateless** — no server-side storage, no database lookup per request
- **Self-contained** — carries its own user info, roles, and permissions
- **Scalable** — perfect for distributed systems and microservices
- **Standardized** — RFC 7519, wide library support, `jwt.io` for debugging
- **Flexible** — custom claims can carry any data

## Cons
- **Cannot be revoked** before expiry (without adding server-side state, defeating the purpose)
- **Payload is readable** by anyone (not encrypted)
- **Size** — JWTs grow with claims; can become large in HTTP headers
- **Clock dependency** — expiry relies on synchronized clocks between issuer and verifier
- **Complexity** — more moving parts than simple bearer tokens

## Weaknesses
- **Algorithm confusion attacks** — "alg: none", RSA/HMAC confusion
- **Token theft** — stolen JWTs are valid until expiry; can't be remotely killed
- **Sensitive data leakage** — developers accidentally put PII in payload
- **Oversized tokens** — too many claims → HTTP header size limits exceeded
- **Key management** — secret/key rotation requires careful coordination
- **No built-in refresh mechanism** — must implement refresh tokens separately

## When to Use
- Microservices architecture (service-to-service auth)
- APIs that need to scale horizontally
- When you want to avoid server-side session state
- Short-lived access tokens paired with refresh tokens

## When NOT to Use
- When instant revocation is critical (use bearer tokens instead)
- When tokens need to carry sensitive data (use JWE or keep data server-side)
- Simple single-server applications (bearer tokens are simpler)
- When you don't control all token consumers (consider OAuth2)
