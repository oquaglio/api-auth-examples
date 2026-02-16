"""
JWT Tamper Demo
===============
Demonstrates that modifying a JWT payload invalidates its signature.

This is the core security property of JWTs:
- Anyone can READ the payload (it's just Base64)
- But MODIFYING the payload breaks the signature
- Only someone with the secret key can create a valid signature

Also demonstrates the infamous "alg: none" attack and how to prevent it.
"""

import base64
import json

import httpx
import jwt as pyjwt

BASE_URL = "http://localhost:8003"

GREEN = "\033[92m"
RED = "\033[91m"
YELLOW = "\033[93m"
CYAN = "\033[96m"
RESET = "\033[0m"
BOLD = "\033[1m"


def base64url_encode(data: bytes) -> str:
    """Base64url encode without padding (JWT format)."""
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def base64url_decode(data: str) -> bytes:
    padding = 4 - len(data) % 4
    if padding != 4:
        data += "=" * padding
    return base64.urlsafe_b64decode(data)


def main():
    print(f"{BOLD}JWT Tamper Demo — Proving Signatures Prevent Forgery{RESET}\n")

    with httpx.Client() as client:
        # Get a legitimate JWT
        print(f"{CYAN}Step 1: Get a legitimate JWT for bob (role=user){RESET}")
        response = client.post(
            f"{BASE_URL}/login",
            params={"username": "bob", "password": "secret456"},
        )
        token = response.json()["access_token"]

        # Decode to show current claims
        payload_b64 = token.split(".")[1]
        payload = json.loads(base64url_decode(payload_b64))
        print(f"  Current claims: {json.dumps(payload, indent=2, default=str)}")
        print(f"  Role: {payload['role']} (not admin)\n")

        # Verify it works but can't access admin
        print(f"{GREEN}Step 2: Bob can access /protected but NOT /admin{RESET}")
        response = client.get(
            f"{BASE_URL}/protected",
            headers={"Authorization": f"Bearer {token}"},
        )
        print(f"  /protected: {response.status_code} — {response.json().get('message', response.json().get('detail'))}")

        response = client.get(
            f"{BASE_URL}/admin",
            headers={"Authorization": f"Bearer {token}"},
        )
        print(f"  /admin:     {response.status_code} — {response.json().get('detail', response.json().get('message'))}\n")

        # ── Attack 1: Tamper with the payload ──────────────────
        print(f"{RED}Step 3: ATTACK — Modify payload to change role to 'admin'{RESET}")

        # Split the token
        header_b64, payload_b64, signature_b64 = token.split(".")

        # Decode and modify the payload
        payload = json.loads(base64url_decode(payload_b64))
        payload["role"] = "admin"
        payload["username"] = "admin"  # Also try changing username
        print(f"  Modified claims: {json.dumps(payload, indent=2, default=str)}")

        # Re-encode the modified payload
        tampered_payload_b64 = base64url_encode(json.dumps(payload).encode())

        # Reassemble the token with the original signature
        tampered_token = f"{header_b64}.{tampered_payload_b64}.{signature_b64}"

        print(f"\n  Original token:  ...{token[-30:]}")
        print(f"  Tampered token:  ...{tampered_token[-30:]}\n")

        # Try to use the tampered token
        print(f"{GREEN}Step 4: Server rejects the tampered token{RESET}")
        response = client.get(
            f"{BASE_URL}/protected",
            headers={"Authorization": f"Bearer {tampered_token}"},
        )
        print(f"  Status: {response.status_code}")
        print(f"  Body:   {response.json()}")
        print(f"\n  {GREEN}The signature no longer matches the modified payload!{RESET}")
        print(f"  {GREEN}The server recomputed HMAC(header + modified_payload, secret){RESET}")
        print(f"  {GREEN}and it didn't match the original signature.{RESET}\n")

        # ── Attack 2: The "alg: none" attack ───────────────────
        print(f"{RED}Step 5: ATTACK — The 'alg: none' vulnerability{RESET}")
        print(f"  {YELLOW}In early JWT libraries, an attacker could:{RESET}")
        print(f"    1. Change the header 'alg' from 'HS256' to 'none'")
        print(f"    2. Remove the signature entirely")
        print(f"    3. The server would skip signature verification!\n")

        # Construct an "alg: none" token
        none_header = base64url_encode(json.dumps({"alg": "none", "typ": "JWT"}).encode())
        malicious_payload = base64url_encode(json.dumps({
            "sub": "bob", "role": "admin", "username": "bob",
            "iss": "jwt-demo-server", "exp": 9999999999, "iat": 1700000000,
        }).encode())
        none_token = f"{none_header}.{malicious_payload}."

        print(f"  Crafted 'alg: none' token: {none_token[:60]}...")

        # Our server correctly rejects this
        response = client.get(
            f"{BASE_URL}/protected",
            headers={"Authorization": f"Bearer {none_token}"},
        )
        print(f"\n  Server response: {response.status_code} — {response.json()['detail']}")
        print(f"\n  {GREEN}Our server is SAFE because it specifies algorithms=['HS256']{RESET}")
        print(f"  {GREEN}in jwt.decode(). The 'none' algorithm is not in the whitelist.{RESET}")
        print(f"  {RED}Vulnerable code: jwt.decode(token, secret)  # no algorithms param{RESET}")
        print(f"  {GREEN}Safe code:       jwt.decode(token, secret, algorithms=['HS256']){RESET}\n")

    print(f"{BOLD}Key Takeaways:{RESET}")
    print(f"  - Modifying the payload breaks the signature → server rejects it")
    print(f"  - An attacker can't forge a valid signature without the secret key")
    print(f"  - ALWAYS whitelist algorithms: algorithms=['HS256'] or ['RS256']")
    print(f"  - Never trust the 'alg' field in the token header for algorithm selection")
    print(f"  - The 'alg: none' attack was one of the most famous JWT vulnerabilities")


if __name__ == "__main__":
    main()
