"""
JWT Auth Client
===============
Demonstrates obtaining and using JWTs, including:
- Login and token retrieval
- Accessing protected resources
- Role-based access control
- Inspecting JWT structure
"""

import httpx

BASE_URL = "http://localhost:8003"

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
    import json
    print(f"  Body:   {json.dumps(response.json(), indent=2, default=str)}")


def main():
    print(f"{BOLD}JWT Auth — Client Demo{RESET}")
    print("Demonstrates JWT authentication with HS256 signing.\n")

    with httpx.Client() as client:
        # ── Step 1: Login as alice (admin) ─────────────────────
        print_header("Step 1: Login as alice (admin role)")
        response = client.post(
            f"{BASE_URL}/login",
            params={"username": "alice", "password": "password123"},
        )
        print_response(response)
        alice_token = response.json()["access_token"]

        # Show the JWT structure
        parts = alice_token.split(".")
        print(f"\n  {YELLOW}JWT has 3 parts separated by dots:{RESET}")
        print(f"  Header:    {parts[0][:50]}...")
        print(f"  Payload:   {parts[1][:50]}...")
        print(f"  Signature: {parts[2][:50]}...")
        print(f"  {YELLOW}Run decode_demo.py to see what's inside!{RESET}")

        # ── Step 2: Access protected resource ──────────────────
        print_header("Step 2: Access /protected with alice's JWT")
        response = client.get(
            f"{BASE_URL}/protected",
            headers={"Authorization": f"Bearer {alice_token}"},
        )
        print_response(response)

        # ── Step 3: Access admin endpoint ──────────────────────
        print_header("Step 3: Access /admin with alice's JWT (admin role)")
        response = client.get(
            f"{BASE_URL}/admin",
            headers={"Authorization": f"Bearer {alice_token}"},
        )
        print_response(response)

        # ── Step 4: Login as bob (user role) ───────────────────
        print_header("Step 4: Login as bob (user role)")
        response = client.post(
            f"{BASE_URL}/login",
            params={"username": "bob", "password": "secret456"},
        )
        bob_token = response.json()["access_token"]
        print(f"  {GREEN}Bob's token obtained{RESET}")

        # ── Step 5: Bob tries admin endpoint ───────────────────
        print_header("Step 5: Bob tries /admin (should fail — wrong role)")
        response = client.get(
            f"{BASE_URL}/admin",
            headers={"Authorization": f"Bearer {bob_token}"},
        )
        print_response(response)
        print(f"\n  {YELLOW}Bob's JWT has role='user', but /admin requires role='admin'.{RESET}")
        print(f"  {YELLOW}The role is embedded IN the token as a custom claim.{RESET}")

        # ── Step 6: No server-side state ───────────────────────
        print_header("Step 6: Key insight — no server-side state")
        print(f"  {YELLOW}Unlike bearer tokens, the server does NOT store JWTs.{RESET}")
        print(f"  {YELLOW}Validation is purely cryptographic:{RESET}")
        print(f"    1. Decode the header and payload")
        print(f"    2. Recompute the signature using the secret key")
        print(f"    3. Compare with the token's signature")
        print(f"    4. Check claims (exp, iss, etc.)")
        print(f"  {YELLOW}No database lookup needed — this is what makes JWTs scalable.{RESET}")

    print(f"\n{BOLD}Key Takeaways:{RESET}")
    print("  - JWTs are self-contained — they carry their own claims")
    print("  - Validation is stateless — no database lookup needed")
    print("  - Custom claims enable role-based access control")
    print("  - The payload is readable by anyone (see decode_demo.py)")
    print("  - The signature prevents tampering (see tamper_demo.py)")
    print("  - Tokens can't be revoked before expiry (see expiry_demo.py)")


if __name__ == "__main__":
    main()
