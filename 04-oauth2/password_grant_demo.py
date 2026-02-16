"""
OAuth2 Password Grant Demo (DEPRECATED)
========================================
Included for educational comparison — do NOT use in new applications.

The Resource Owner Password Credentials grant sends the user's username
and password directly to the client, which forwards them to the auth server.
This violates OAuth2's core principle: the client should never see the
user's password.

OAuth 2.1 (the upcoming revision) removes this grant type entirely.

Why it existed:
- For trusted first-party apps where redirects weren't practical
- CLI tools owned by the API provider
- Migration path from legacy direct-auth systems

Why it's deprecated:
- Client sees user's password directly
- No support for MFA, CAPTCHA, or advanced auth features
- Trains users to enter passwords into arbitrary apps
- Authorization Code flow with PKCE works for all these use cases now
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
    print(f"{BOLD}OAuth2 Password Grant (DEPRECATED){RESET}")
    print(f"{RED}WARNING: This grant type is deprecated in OAuth 2.1.{RESET}")
    print(f"{RED}It is included here for educational comparison only.{RESET}\n")

    with httpx.Client() as client:
        # ── Step 1: Send credentials directly to /token ────────
        print(f"{CYAN}Step 1: Send user credentials directly to the token endpoint{RESET}")
        print(f"  POST {AUTH_SERVER}/token")
        print(f"  grant_type=password")
        print(f"  username=alice")
        print(f"  password=password123")
        print(f"  client_id=webapp-client")
        print(f"  client_secret=webapp-secret\n")

        print(f"  {RED}Notice: The client application has the user's password!{RESET}")
        print(f"  {RED}In the Authorization Code flow, the client never sees it.{RESET}\n")

        response = client.post(
            f"{AUTH_SERVER}/token",
            data={
                "grant_type": "password",
                "username": "alice",
                "password": "password123",
                "client_id": "webapp-client",
                "client_secret": "webapp-secret",
                "scope": "read:profile read:data",
            },
        )

        if response.status_code != 200:
            print(f"{RED}Error: {response.json()}{RESET}")
            return

        token_data = response.json()
        access_token = token_data["access_token"]
        print(f"  {GREEN}Token received:{RESET}")
        print(f"    access_token: {access_token[:30]}...")
        print(f"    scope: {token_data['scope']}\n")

        # ── Step 2: Use the token ─────────────────────────────
        print(f"{CYAN}Step 2: Use the token (works the same as any OAuth2 token){RESET}")

        response = client.get(
            f"{RESOURCE_SERVER}/api/profile",
            headers={"Authorization": f"Bearer {access_token}"},
        )
        print(f"  /api/profile: {response.json()}\n")

    # ── Comparison ─────────────────────────────────────────
    print(f"{BOLD}Password Grant vs Authorization Code Flow:{RESET}")
    print(f"{'─'*60}")
    print(f"  {'Feature':<30} {'Password':<15} {'Auth Code':<15}")
    print(f"{'─'*60}")
    print(f"  {'Client sees password':<30} {RED}{'Yes':<15}{RESET} {GREEN}{'No':<15}{RESET}")
    print(f"  {'MFA support':<30} {RED}{'No':<15}{RESET} {GREEN}{'Yes':<15}{RESET}")
    print(f"  {'Browser redirect needed':<30} {GREEN}{'No':<15}{RESET} {YELLOW}{'Yes':<15}{RESET}")
    print(f"  {'PKCE protection':<30} {RED}{'N/A':<15}{RESET} {GREEN}{'Yes':<15}{RESET}")
    print(f"  {'OAuth 2.1 status':<30} {RED}{'Removed':<15}{RESET} {GREEN}{'Recommended':<15}{RESET}")
    print(f"{'─'*60}")
    print(f"\n  {YELLOW}Bottom line: Always prefer Authorization Code + PKCE.{RESET}")
    print(f"  {YELLOW}Even for CLI tools and native apps, the auth code flow{RESET}")
    print(f"  {YELLOW}can be used with a local redirect URI (like we did in{RESET}")
    print(f"  {YELLOW}auth_code_flow_demo.py).{RESET}")


if __name__ == "__main__":
    main()
