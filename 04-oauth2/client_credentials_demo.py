"""
OAuth2 Client Credentials Demo
===============================
The simplest OAuth2 flow: machine-to-machine authentication.

No user is involved — the client (a backend service) authenticates
with its own credentials (client_id + client_secret) and gets an
access token directly.

Use case: Microservice A calling Microservice B's API.

Flow:
  Client (Service)             Authorization Server        Resource Server
       │                              │                          │
       │  POST /token                 │                          │
       │  grant_type=client_credentials                          │
       │  client_id=...               │                          │
       │  client_secret=...           │                          │
       │ ───────────────────────────► │                          │
       │                              │                          │
       │  {"access_token": "..."}     │                          │
       │ ◄─────────────────────────── │                          │
       │                              │                          │
       │  GET /api/data                                          │
       │  Authorization: Bearer ...                              │
       │ ──────────────────────────────────────────────────────► │
       │                              │                          │
       │  {"items": [...]}            │      /introspect         │
       │ ◄────────────────────────────│─────────────────────────►│
       │                              │                          │
"""

import httpx

AUTH_SERVER = "http://localhost:9000"
RESOURCE_SERVER = "http://localhost:9001"

GREEN = "\033[92m"
RED = "\033[91m"
YELLOW = "\033[93m"
CYAN = "\033[96m"
RESET = "\033[0m"
BOLD = "\033[1m"


def main():
    print(f"{BOLD}OAuth2 Client Credentials Flow{RESET}")
    print("Machine-to-machine authentication — no user involved.\n")

    with httpx.Client() as client:
        # ── Step 1: Request a token ────────────────────────────
        print(f"{CYAN}Step 1: Request an access token{RESET}")
        print(f"  POST {AUTH_SERVER}/token")
        print(f"  grant_type=client_credentials")
        print(f"  client_id=service-client")
        print(f"  client_secret=service-secret")
        print(f"  scope=read:data\n")

        response = client.post(
            f"{AUTH_SERVER}/token",
            data={
                "grant_type": "client_credentials",
                "client_id": "service-client",
                "client_secret": "service-secret",
                "scope": "read:data",
            },
        )

        if response.status_code != 200:
            print(f"{RED}Error: {response.json()}{RESET}")
            return

        token_data = response.json()
        access_token = token_data["access_token"]
        print(f"  {GREEN}Token received:{RESET}")
        print(f"    access_token: {access_token[:30]}...")
        print(f"    token_type:   {token_data['token_type']}")
        print(f"    expires_in:   {token_data['expires_in']} seconds")
        print(f"    scope:        {token_data['scope']}\n")

        # ── Step 2: Access protected resource ──────────────────
        print(f"{CYAN}Step 2: Access the resource server with the token{RESET}")
        print(f"  GET {RESOURCE_SERVER}/api/data")
        print(f"  Authorization: Bearer {access_token[:20]}...\n")

        response = client.get(
            f"{RESOURCE_SERVER}/api/data",
            headers={"Authorization": f"Bearer {access_token}"},
        )
        print(f"  {GREEN}Response ({response.status_code}):{RESET}")
        import json
        print(f"  {json.dumps(response.json(), indent=2)}\n")

        # ── Step 3: Try an endpoint that requires user context ─
        print(f"{CYAN}Step 3: Try /api/profile (requires user context){RESET}")
        print(f"  {YELLOW}Client credentials tokens have no 'username' — no user is involved{RESET}\n")

        response = client.get(
            f"{RESOURCE_SERVER}/api/profile",
            headers={"Authorization": f"Bearer {access_token}"},
        )

        # This may fail with 403 (no read:profile scope) or a custom error
        color = GREEN if response.status_code == 200 else RED
        print(f"  {color}Response ({response.status_code}):{RESET}")
        print(f"  {response.json()}\n")

        # ── Step 4: Try requesting a scope we don't have ───────
        print(f"{CYAN}Step 4: Request a scope not allowed for this client{RESET}")
        response = client.post(
            f"{AUTH_SERVER}/token",
            data={
                "grant_type": "client_credentials",
                "client_id": "service-client",
                "client_secret": "service-secret",
                "scope": "read:profile",  # service-client doesn't have this scope
            },
        )
        color = GREEN if response.status_code == 200 else RED
        print(f"  {color}Response ({response.status_code}):{RESET}")
        print(f"  {response.json()}\n")

    print(f"{BOLD}Key Takeaways:{RESET}")
    print(f"  - No user involved — the application authenticates as itself")
    print(f"  - Simplest OAuth2 flow — just one POST to /token")
    print(f"  - Perfect for microservice-to-microservice communication")
    print(f"  - Scopes limit what the token can do")
    print(f"  - The resource server validates tokens via introspection")


if __name__ == "__main__":
    main()
