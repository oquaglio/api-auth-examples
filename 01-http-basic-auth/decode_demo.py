"""
Base64 Decode Demo
==================
Proves that HTTP Basic Auth uses Base64 ENCODING, not encryption.
Anyone who intercepts the Authorization header can instantly recover the credentials.

This is the #1 reason Basic Auth MUST be used over HTTPS.
"""

import base64

GREEN = "\033[92m"
RED = "\033[91m"
YELLOW = "\033[93m"
CYAN = "\033[96m"
RESET = "\033[0m"
BOLD = "\033[1m"


def main():
    print(f"{BOLD}Base64 Decode Demo — Proving Basic Auth is NOT Encrypted{RESET}\n")

    # Simulate what a client sends
    username = "alice"
    password = "password123"
    credentials = f"{username}:{password}"

    # Step 1: Encode (what the client does)
    encoded = base64.b64encode(credentials.encode()).decode()
    auth_header = f"Basic {encoded}"

    print(f"{CYAN}Step 1: Client constructs the Authorization header{RESET}")
    print(f"  Credentials:  {username}:{password}")
    print(f"  Base64 encode: {encoded}")
    print(f"  Full header:   Authorization: {auth_header}")

    # Step 2: Decode (what ANYONE can do — no key needed)
    print(f"\n{RED}Step 2: An attacker intercepts the header and decodes it{RESET}")
    print(f"  Intercepted:  {auth_header}")

    token_part = auth_header.split(" ")[1]  # Remove "Basic " prefix
    decoded = base64.b64decode(token_part).decode()

    print(f"  Base64 decode: {decoded}")
    parts = decoded.split(":", 1)
    print(f"  Username:      {parts[0]}")
    print(f"  Password:      {parts[1]}")

    print(f"\n{RED}{BOLD}The credentials are fully recovered with zero effort!{RESET}")
    print(f"{RED}Base64 is an encoding scheme (like ASCII or UTF-8), NOT encryption.{RESET}")
    print(f"{RED}There is no key, no secret — it is 100% reversible by anyone.{RESET}")

    # Step 3: Show the contrast
    print(f"\n{YELLOW}Why does Basic Auth use Base64 at all?{RESET}")
    print("  HTTP headers must be ASCII-safe. Base64 converts arbitrary bytes")
    print("  (including special characters in passwords) into safe ASCII characters.")
    print("  It's about transport safety, not security.")

    print(f"\n{GREEN}The fix: Always use HTTPS (TLS) with Basic Auth{RESET}")
    print("  HTTPS encrypts the entire HTTP request (headers + body) in transit.")
    print("  Without HTTPS, Basic Auth credentials travel in plaintext.")
    print("  Even with HTTPS, consider that the server must store/validate")
    print("  credentials on every request — token-based auth avoids this.")


if __name__ == "__main__":
    main()
