"""
Token Revocation Demo
=====================
Demonstrates why server-side token revocation matters and how it contrasts with JWTs.

Scenario: A user's token is compromised. With bearer tokens, the server can
instantly revoke it. With JWTs, you'd have to wait for expiry (or build a
revocation list, which negates the stateless advantage).
"""

import time

import httpx

BASE_URL = "http://localhost:8002"

GREEN = "\033[92m"
RED = "\033[91m"
YELLOW = "\033[93m"
CYAN = "\033[96m"
RESET = "\033[0m"
BOLD = "\033[1m"


def main():
    print(f"{BOLD}Token Revocation Demo{RESET}")
    print("Simulates a compromised token being revoked.\n")

    with httpx.Client() as client:
        # Login and get a token
        response = client.post(
            f"{BASE_URL}/login",
            params={"username": "alice", "password": "password123"},
        )
        token = response.json()["access_token"]
        print(f"{GREEN}1. Alice logs in and gets a token{RESET}")
        print(f"   Token: {token[:30]}...\n")

        # Use the token successfully
        response = client.get(
            f"{BASE_URL}/protected",
            headers={"Authorization": f"Bearer {token}"},
        )
        print(f"{GREEN}2. Alice uses the token — success{RESET}")
        print(f"   Response: {response.json()}\n")

        # Simulate an attacker also having the token
        print(f"{RED}3. Attacker intercepts the token!{RESET}")
        print(f"   The attacker now has: {token[:30]}...\n")

        # Attacker uses it (it works — "bearer" means whoever holds it gets access)
        response = client.get(
            f"{BASE_URL}/protected",
            headers={"Authorization": f"Bearer {token}"},
        )
        print(f"{RED}4. Attacker uses the stolen token — it works!{RESET}")
        print(f"   Response: {response.json()}")
        print(f"   {YELLOW}'Bearer' means 'whoever bears this token gets access'{RESET}\n")

        # Alice notices and revokes the token
        print(f"{CYAN}5. Alice notices suspicious activity and revokes the token{RESET}")
        response = client.post(
            f"{BASE_URL}/logout",
            headers={"Authorization": f"Bearer {token}"},
        )
        print(f"   Revocation: {response.json()}\n")

        # Attacker tries again — fails immediately
        response = client.get(
            f"{BASE_URL}/protected",
            headers={"Authorization": f"Bearer {token}"},
        )
        print(f"{GREEN}6. Attacker tries the stolen token again — BLOCKED{RESET}")
        print(f"   Response: {response.status_code} {response.json()}\n")

        # Alice gets a new token
        response = client.post(
            f"{BASE_URL}/login",
            params={"username": "alice", "password": "password123"},
        )
        new_token = response.json()["access_token"]
        print(f"{GREEN}7. Alice logs in again and gets a NEW token{RESET}")
        print(f"   New token: {new_token[:30]}...")
        print(f"   Old token is permanently dead.\n")

    print(f"{BOLD}Bearer Token Revocation vs JWT:{RESET}")
    print(f"  {GREEN}Bearer tokens:{RESET} Server deletes from store → instant revocation")
    print(f"  {RED}JWTs:{RESET} Self-contained, no store → server can't easily revoke them")
    print(f"  {YELLOW}JWT workaround:{RESET} Maintain a 'blacklist' of revoked JWTs,")
    print(f"    but this brings back server-side state — defeating the purpose of JWTs")


if __name__ == "__main__":
    main()
