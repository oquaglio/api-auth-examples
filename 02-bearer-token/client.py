"""
Bearer Token Auth Client
========================
Demonstrates the full lifecycle of bearer token authentication:
1. Login (exchange credentials for a token)
2. Use the token to access protected resources
3. Logout (revoke the token)
4. Try to use the revoked token (fails)
"""

import httpx

BASE_URL = "http://localhost:8002"

GREEN = "\033[92m"
RED = "\033[91m"
YELLOW = "\033[93m"
CYAN = "\033[96m"
RESET = "\033[0m"
BOLD = "\033[1m"


def print_header(title: str):
    print(f"\n{'='*60}")
    print(f"{BOLD}{CYAN}{title}{RESET}")
    print(f"{'='*60}")


def print_response(response: httpx.Response):
    color = GREEN if response.status_code == 200 else RED
    print(f"  {color}Status: {response.status_code}{RESET}")
    print(f"  Body:   {response.json()}")


def main():
    print(f"{BOLD}Bearer Token Auth — Client Demo{RESET}")
    print("This demo shows the complete token lifecycle.\n")
    print("Unlike Basic Auth, credentials are sent ONLY ONCE (at login).")
    print("After that, a token is used for all requests.\n")

    with httpx.Client() as client:
        # ── Step 1: Login ──────────────────────────────────────
        print_header("Step 1: Login (exchange credentials for a token)")
        print(f"  {YELLOW}POST /login with username=alice, password=password123{RESET}")

        response = client.post(
            f"{BASE_URL}/login",
            params={"username": "alice", "password": "password123"},
        )
        print_response(response)

        token = response.json()["access_token"]
        print(f"\n  {YELLOW}Received token: {token[:20]}...{RESET}")
        print(f"  {YELLOW}This is an opaque string — it has no inherent meaning.{RESET}")
        print(f"  {YELLOW}The server must look it up in its store to validate it.{RESET}")

        # ── Step 2: Access protected resource ──────────────────
        print_header("Step 2: Use the token to access /protected")
        print(f"  {YELLOW}GET /protected with Authorization: Bearer <token>{RESET}")

        response = client.get(
            f"{BASE_URL}/protected",
            headers={"Authorization": f"Bearer {token}"},
        )
        print_response(response)

        # ── Step 3: Check active tokens ────────────────────────
        print_header("Step 3: Check server-side token store")
        print(f"  {YELLOW}The server maintains state for every active token.{RESET}")

        response = client.get(f"{BASE_URL}/active-tokens")
        print_response(response)

        # ── Step 4: Login as another user ──────────────────────
        print_header("Step 4: Login as bob (second user)")
        response = client.post(
            f"{BASE_URL}/login",
            params={"username": "bob", "password": "secret456"},
        )
        print_response(response)
        bob_token = response.json()["access_token"]

        response = client.get(f"{BASE_URL}/active-tokens")
        print(f"  {YELLOW}Active tokens now: {response.json()['active_token_count']}{RESET}")

        # ── Step 5: Logout (revoke alice's token) ──────────────
        print_header("Step 5: Logout (revoke alice's token)")
        print(f"  {YELLOW}POST /logout with alice's token{RESET}")

        response = client.post(
            f"{BASE_URL}/logout",
            headers={"Authorization": f"Bearer {token}"},
        )
        print_response(response)

        # ── Step 6: Try to use revoked token ───────────────────
        print_header("Step 6: Try to use alice's revoked token")
        print(f"  {YELLOW}GET /protected with the revoked token{RESET}")

        response = client.get(
            f"{BASE_URL}/protected",
            headers={"Authorization": f"Bearer {token}"},
        )
        print_response(response)
        print(f"\n  {RED}The token was revoked — instant invalidation!{RESET}")
        print(f"  {RED}This is a key advantage over JWTs, which can't be easily revoked.{RESET}")

        # ── Step 7: Bob's token still works ────────────────────
        print_header("Step 7: Bob's token still works independently")

        response = client.get(
            f"{BASE_URL}/protected",
            headers={"Authorization": f"Bearer {bob_token}"},
        )
        print_response(response)

    print(f"\n{BOLD}Key Takeaways:{RESET}")
    print("  - Credentials sent only once (at login) — not with every request")
    print("  - Tokens are opaque random strings — no embedded data")
    print("  - Server must store every active token (stateful)")
    print("  - Revocation is instant (just delete from store)")
    print("  - Each token is independent — revoking one doesn't affect others")


if __name__ == "__main__":
    main()
