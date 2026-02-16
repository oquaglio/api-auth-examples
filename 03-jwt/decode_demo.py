"""
JWT Decode Demo
===============
Proves that JWTs are SIGNED, not ENCRYPTED.
Anyone can read the payload without the secret key.

This is the most common misconception about JWTs:
people assume that because the token looks like gibberish,
the data is encrypted. It's not — it's just Base64-encoded.
"""

import base64
import json

import httpx

BASE_URL = "http://localhost:8003"

GREEN = "\033[92m"
RED = "\033[91m"
YELLOW = "\033[93m"
CYAN = "\033[96m"
RESET = "\033[0m"
BOLD = "\033[1m"


def base64url_decode(data: str) -> bytes:
    """Decode Base64url (JWT uses URL-safe Base64 without padding)."""
    # Add padding if necessary
    padding = 4 - len(data) % 4
    if padding != 4:
        data += "=" * padding
    return base64.urlsafe_b64decode(data)


def main():
    print(f"{BOLD}JWT Decode Demo — Proving JWTs Are NOT Encrypted{RESET}\n")

    # Get a real JWT from the server
    print(f"{CYAN}Step 1: Obtain a JWT from the server{RESET}")
    with httpx.Client() as client:
        response = client.post(
            f"{BASE_URL}/login",
            params={"username": "alice", "password": "password123"},
        )
        token = response.json()["access_token"]

    print(f"  Raw JWT: {token[:80]}...\n")

    # Split the JWT into its three parts
    parts = token.split(".")
    if len(parts) != 3:
        print("Error: JWT should have exactly 3 parts!")
        return

    header_b64, payload_b64, signature_b64 = parts

    # Decode the header (part 1)
    print(f"{CYAN}Step 2: Decode the HEADER (part 1 of 3){RESET}")
    print(f"  Base64:  {header_b64}")
    header_json = json.loads(base64url_decode(header_b64))
    print(f"  Decoded: {json.dumps(header_json, indent=2)}")
    print(f"  {YELLOW}^ The algorithm (alg) and token type (typ) are plaintext!{RESET}\n")

    # Decode the payload (part 2) — THIS IS THE KEY POINT
    print(f"{RED}Step 3: Decode the PAYLOAD (part 2 of 3){RESET}")
    print(f"  Base64:  {payload_b64}")
    payload_json = json.loads(base64url_decode(payload_b64))
    print(f"  Decoded: {json.dumps(payload_json, indent=2, default=str)}")
    print(f"\n  {RED}{BOLD}ALL claims are visible in plaintext!{RESET}")
    print(f"  {RED}username: {payload_json.get('username')}{RESET}")
    print(f"  {RED}role:     {payload_json.get('role')}{RESET}")
    print(f"  {RED}sub:      {payload_json.get('sub')}{RESET}")
    print(f"  {RED}No secret key was needed to read this!{RESET}\n")

    # Show the signature (part 3)
    print(f"{CYAN}Step 4: The SIGNATURE (part 3 of 3){RESET}")
    print(f"  Base64:  {signature_b64}")
    print(f"  {YELLOW}The signature is a cryptographic hash of header + payload.{RESET}")
    print(f"  {YELLOW}It CANNOT be decoded into readable data.{RESET}")
    print(f"  {YELLOW}Its purpose: prove the token hasn't been tampered with.{RESET}\n")

    # Using PyJWT to decode without verification
    print(f"{CYAN}Step 5: Using PyJWT to decode without verification{RESET}")
    import jwt
    unverified = jwt.decode(token, options={"verify_signature": False})
    print(f"  jwt.decode(token, options={{'verify_signature': False}}):")
    print(f"  {json.dumps(unverified, indent=2, default=str)}\n")

    # Summary
    print(f"{BOLD}{'='*60}{RESET}")
    print(f"{BOLD}Summary: JWT = Signed, NOT Encrypted{RESET}")
    print(f"{'='*60}")
    print(f"  {RED}NEVER put sensitive data in JWT payloads:{RESET}")
    print(f"    - Passwords, credit card numbers, SSNs, API keys")
    print(f"    - Anything you wouldn't want in a URL parameter")
    print(f"  {GREEN}Safe to put in JWT payloads:{RESET}")
    print(f"    - User ID, username, email")
    print(f"    - Roles, permissions, scopes")
    print(f"    - Expiry time, issuer, audience")
    print(f"  {YELLOW}If you need encrypted tokens, use JWE (JSON Web Encryption){RESET}")
    print(f"  {YELLOW}JWE encrypts the payload so only the intended recipient can read it.{RESET}")


if __name__ == "__main__":
    main()
