# API Authentication Examples

A hands-on educational repository demonstrating 5 common API authentication methods, from simplest to most complex. Each demo is self-contained, runnable, and includes explanations of inner workings, pros, cons, and security considerations.

## Authentication Methods

| Feature | Basic Auth | Bearer Token | JWT | OAuth2 | SSO/OIDC |
|---------|-----------|-------------|-----|--------|----------|
| **Complexity** | Very Low | Low | Medium | High | High |
| **Statefulness** | Stateless | Stateful | Stateless | Both | Both |
| **Revocable** | N/A (no tokens) | Yes (immediate) | Hard (wait for expiry) | Yes | Yes |
| **Scalable** | Yes | Limited (DB lookup) | Very (no DB needed) | Yes | Yes |
| **Creds Exposed to Client** | Yes | No (after login) | No (after login) | No | No |
| **Delegated Auth** | No | No | No | Yes | Yes |
| **Standard** | RFC 7617 | RFC 6750 | RFC 7519 | RFC 6749 | OIDC 1.0 |
| **Best For** | Internal APIs, scripts | Simple web apps | Microservices, APIs | Third-party access | Enterprise apps |

## Demos

| # | Demo | What You'll Learn | Port(s) |
|---|------|-------------------|---------|
| 01 | [HTTP Basic Auth](01-http-basic-auth/) | Base64 encoding, credential transport, timing attacks | 8001 |
| 02 | [Bearer Token](02-bearer-token/) | Opaque tokens, server-side state, revocation | 8002 |
| 03 | [JWT](03-jwt/) | Token structure, signing vs encryption, expiry, tampering | 8003-8004 |
| 04 | [OAuth2](04-oauth2/) | Authorization flows, scopes, delegated access | 9000-9001 |
| 05 | [SSO / OIDC](05-sso-oidc/) | Federated identity, single sign-on, ID tokens | 10000-10002 |

## Prerequisites

- Python 3.10+
- [uv](https://docs.astral.sh/uv/getting-started/installation/) (fast Python package manager)

## Quick Start

Each demo is self-contained. Pick any one and run:

```bash
cd 01-http-basic-auth/             # or any demo folder
uv venv                            # create a virtual environment
source .venv/bin/activate          # activate it
uv pip install -r requirements.txt
python server.py                    # Terminal 1: start the server
python client.py                    # Terminal 2: run the demo client
```

Every server also has interactive API docs at `http://localhost:<port>/docs` (Swagger UI).

## Learning Path

The demos are numbered in recommended learning order. Each builds on concepts from the previous:

1. **Basic Auth** — Understand how credentials travel in HTTP headers
2. **Bearer Token** — Separate authentication (login) from authorization (token usage)
3. **JWT** — Make tokens self-contained and stateless
4. **OAuth2** — Delegate authorization without sharing credentials
5. **SSO/OIDC** — Add identity federation on top of OAuth2

## Security Disclaimer

These demos are **educational**. They use hardcoded secrets, in-memory stores, and HTTP (not HTTPS). **Do not use this code in production** without proper secret management, TLS, and security hardening.
