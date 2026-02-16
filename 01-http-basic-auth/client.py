"""
HTTP Basic Auth Client
======================
Demonstrates how to call a Basic Auth-protected API using httpx.

Shows three scenarios:
1. Successful authentication with correct credentials
2. Failed authentication with wrong password
3. Request without any credentials
"""

import httpx

BASE_URL = "http://localhost:8001"

# ANSI color codes for readable terminal output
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


def print_request(method: str, url: str, headers: dict):
    print(f"\n{YELLOW}>>> {method} {url}{RESET}")
    for key, value in headers.items():
        print(f"    {key}: {value}")


def print_response(response: httpx.Response):
    color = GREEN if response.status_code == 200 else RED
    print(f"\n{color}<<< {response.status_code} {response.reason_phrase}{RESET}")
    for key, value in response.headers.items():
        if key.lower() in ("www-authenticate", "content-type"):
            print(f"    {key}: {value}")
    print(f"    Body: {response.json()}")


def main():
    print(f"{BOLD}HTTP Basic Auth — Client Demo{RESET}")
    print("This demo shows how Basic Auth works at the HTTP level.\n")

    # ── Scenario 1: Successful authentication ──────────────────
    print_header("Scenario 1: Correct credentials (alice/password123)")
    print("The httpx library automatically Base64-encodes the credentials")
    print("and sets the Authorization header.")

    with httpx.Client() as client:
        # httpx's `auth` parameter handles Base64 encoding for us
        response = client.get(f"{BASE_URL}/protected", auth=("alice", "password123"))

        # Show what the actual HTTP request looks like
        # Manually construct what httpx sends to illustrate the header
        import base64

        encoded = base64.b64encode(b"alice:password123").decode()
        print_request("GET", f"{BASE_URL}/protected", {
            "Authorization": f"Basic {encoded}",
        })
        print(f"\n    {YELLOW}^ The value after 'Basic ' is just base64('alice:password123'){RESET}")
        print_response(response)

    # ── Scenario 2: Wrong password ─────────────────────────────
    print_header("Scenario 2: Wrong password (alice/wrongpassword)")

    with httpx.Client() as client:
        response = client.get(f"{BASE_URL}/protected", auth=("alice", "wrongpassword"))

        encoded = base64.b64encode(b"alice:wrongpassword").decode()
        print_request("GET", f"{BASE_URL}/protected", {
            "Authorization": f"Basic {encoded}",
        })
        print_response(response)
        print(f"\n    {YELLOW}Note the 'WWW-Authenticate: Basic' header in the response.")
        print(f"    This tells the client (or browser) that Basic auth is required.{RESET}")

    # ── Scenario 3: No credentials at all ──────────────────────
    print_header("Scenario 3: No credentials")

    with httpx.Client() as client:
        response = client.get(f"{BASE_URL}/protected")

        print_request("GET", f"{BASE_URL}/protected", {})
        print_response(response)

    # ── Scenario 4: Public endpoint (no auth needed) ───────────
    print_header("Scenario 4: Public endpoint (no auth needed)")

    with httpx.Client() as client:
        response = client.get(f"{BASE_URL}/public")

        print_request("GET", f"{BASE_URL}/public", {})
        print_response(response)

    print(f"\n{BOLD}Key Takeaways:{RESET}")
    print("  - Credentials are sent with EVERY request (no session/token)")
    print("  - Base64 is trivially reversible (see decode_demo.py)")
    print("  - Without HTTPS, anyone on the network can read the credentials")
    print("  - The server must validate credentials on every single request")


if __name__ == "__main__":
    main()
