"""
JWT Expiry Demo
===============
Demonstrates JWT expiration — the token works, then stops working after its `exp` claim passes.

This is the main mechanism for limiting JWT lifetime:
- Short-lived tokens (5-15 min) limit damage if stolen
- But the server CANNOT revoke them before expiry (unlike bearer tokens)
- This is the fundamental trade-off of stateless tokens
"""

import time
import json
import base64

import httpx

BASE_URL = "http://localhost:8003"

GREEN = "\033[92m"
RED = "\033[91m"
YELLOW = "\033[93m"
CYAN = "\033[96m"
RESET = "\033[0m"
BOLD = "\033[1m"


def decode_payload(token: str) -> dict:
    """Decode the JWT payload to show the expiry claim."""
    payload_b64 = token.split(".")[1]
    padding = 4 - len(payload_b64) % 4
    if padding != 4:
        payload_b64 += "=" * padding
    return json.loads(base64.urlsafe_b64decode(payload_b64))


def main():
    print(f"{BOLD}JWT Expiry Demo{RESET}")
    print("Demonstrates how JWT expiration works.\n")

    # Get a JWT with a very short expiry (6 seconds)
    expiry_seconds = 6
    expiry_minutes = expiry_seconds / 60

    with httpx.Client() as client:
        print(f"{CYAN}Step 1: Get a JWT with {expiry_seconds}-second expiry{RESET}")
        response = client.post(
            f"{BASE_URL}/login",
            params={
                "username": "alice",
                "password": "password123",
                "expiry_minutes": expiry_minutes,
            },
        )
        token = response.json()["access_token"]

        # Show the expiry claim
        payload = decode_payload(token)
        print(f"  Token payload 'exp' claim: {payload['exp']}")
        print(f"  Token payload 'iat' claim: {payload['iat']}")
        print(f"  Difference: {payload['exp'] - payload['iat']} seconds\n")

        # Use the token immediately — should work
        print(f"{GREEN}Step 2: Use the token immediately{RESET}")
        response = client.get(
            f"{BASE_URL}/protected",
            headers={"Authorization": f"Bearer {token}"},
        )
        print(f"  Status: {response.status_code}")
        print(f"  Body:   {response.json()}\n")

        # Wait for the token to expire
        wait_time = expiry_seconds + 1
        print(f"{YELLOW}Step 3: Waiting {wait_time} seconds for the token to expire...{RESET}")
        for i in range(wait_time):
            remaining = wait_time - i
            print(f"  {remaining}...", end=" ", flush=True)
            time.sleep(1)
        print()

        # Try to use the expired token
        print(f"\n{RED}Step 4: Use the expired token{RESET}")
        response = client.get(
            f"{BASE_URL}/protected",
            headers={"Authorization": f"Bearer {token}"},
        )
        print(f"  Status: {response.status_code}")
        print(f"  Body:   {response.json()}")
        print(f"\n  {RED}The token expired! The server checked the 'exp' claim{RESET}")
        print(f"  {RED}and rejected the request because the current time > exp.{RESET}\n")

        # The token is still structurally valid — it just expired
        print(f"{YELLOW}Step 5: The expired token is still readable{RESET}")
        payload = decode_payload(token)
        print(f"  Payload: {json.dumps(payload, indent=2, default=str)}")
        print(f"  {YELLOW}The data is still there — the server just won't accept it.{RESET}")
        print(f"  {YELLOW}An attacker who stole this token during its lifetime had full access.{RESET}\n")

    print(f"{BOLD}Key Takeaways:{RESET}")
    print(f"  - JWTs use the 'exp' (expiration) claim to limit lifetime")
    print(f"  - The server checks: current_time > exp → reject")
    print(f"  - Shorter expiry = less damage if token is stolen")
    print(f"  - But the server CANNOT force-expire a token before 'exp'")
    print(f"  - This is why JWTs are often paired with refresh tokens:")
    print(f"    short-lived access tokens + long-lived refresh tokens")


if __name__ == "__main__":
    main()
