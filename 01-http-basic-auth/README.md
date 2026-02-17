# 01 — HTTP Basic Authentication

## How It Works

HTTP Basic Auth is the simplest authentication mechanism defined in [RFC 7617](https://datatracker.ietf.org/doc/html/rfc7617).

```
Client                                  Server
  │                                       │
  │  GET /protected                       │
  │  Authorization: Basic YWxpY2U6cGFzcw  │
  │ ────────────────────────────────────► │
  │                                       │  1. Extract header
  │                                       │  2. Base64 decode → "alice:pass"
  │                                       │  3. Validate against user store
  │  200 OK                               │
  │ ◄──────────────────────────────────── │
  │                                       │
```

1. The client concatenates `username:password`
2. Base64-encodes it → e.g., `alice:password123` → `YWxpY2U6cGFzc3dvcmQxMjM=`
3. Sends it in the `Authorization: Basic <encoded>` header
4. The server decodes and validates on every request

If credentials are wrong, the server returns `401 Unauthorized` with a `WWW-Authenticate: Basic` header, which triggers the browser's native login dialog.

## Quick Start

```bash
uv venv && source .venv/bin/activate
uv pip install -r requirements.txt
python server.py          # Terminal 1
python client.py          # Terminal 2
python decode_demo.py     # See why Base64 != encryption
```

Interactive Swagger UI: http://localhost:8001/docs

## Test Users

| Username | Password |
|----------|----------|
| alice | password123 |
| bob | secret456 |

## Files

| File | Purpose |
|------|---------|
| `server.py` | FastAPI server with Basic Auth protection |
| `client.py` | httpx client showing success, failure, and no-auth scenarios |
| `decode_demo.py` | Proves Base64 is encoding, not encryption |

## Key Concepts

### Base64 is NOT Encryption
`decode_demo.py` demonstrates that anyone can reverse Base64 encoding instantly — no key required. It exists only to make binary data safe for HTTP headers, not to provide security.

### Timing Attacks
The server uses `secrets.compare_digest()` instead of `==` for password comparison. A naive `==` short-circuits on the first wrong character, leaking information about how many characters are correct. `compare_digest` takes constant time regardless of input.

### Password Hashing
Passwords are stored as bcrypt hashes, not plaintext. Even if the user store is compromised, attackers can't easily recover the original passwords. The server uses `passlib` for bcrypt hashing and verification.

## Pros
- Dead simple to implement — one header, one check
- Universally supported by HTTP clients, browsers, and servers
- Stateless — no session to manage on the server
- Works well for internal/scripting use cases (curl, CI/CD)

## Cons
- Credentials sent with **every request** (increases exposure surface)
- No logout mechanism (browser caches credentials until tab closes)
- No token expiry — credentials are valid until changed
- Server must validate (hash-check) credentials on every request
- No concept of scopes or permissions beyond authenticated/not

## Weaknesses
- **Without HTTPS**: Credentials are plaintext on the wire (Base64 is trivially reversible)
- **Replay attacks**: An intercepted header can be replayed to gain access
- **Credential stuffing**: If users reuse passwords, compromised creds from other sites work here
- **No rate limiting built in**: Must be added separately to prevent brute force
- **Browser credential caching**: Once entered, browsers cache Basic Auth credentials with no standard way to "log out"

## When to Use
- Internal APIs behind a VPN or firewall
- Simple scripts and automation (curl, CI pipelines)
- Development and testing environments
- **Always** over HTTPS in any real scenario

## When NOT to Use
- Public-facing APIs (prefer OAuth2 or JWT)
- When you need fine-grained permissions (use scopes/roles with tokens)
- When you need logout capability
- Mobile or SPA applications (credentials would be embedded in client code)
