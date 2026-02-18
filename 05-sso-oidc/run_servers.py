"""
SSO/OIDC Server Launcher
=========================
Starts all three servers for the SSO demo:
  - Identity Provider on http://localhost:10000
  - Email App (SP 1) on http://localhost:10001
  - Calendar App (SP 2) on http://localhost:10002

Usage:
    python run_servers.py

Then open http://localhost:10001 in your browser to start the demo.
"""

import subprocess
import sys
import signal
import os

GREEN = "\033[92m"
YELLOW = "\033[93m"
CYAN = "\033[96m"
RESET = "\033[0m"
BOLD = "\033[1m"

processes = []


def cleanup(signum=None, frame=None):
    print(f"\n{YELLOW}Shutting down servers...{RESET}")
    for p in processes:
        p.terminate()
    for p in processes:
        p.wait()
    print(f"{GREEN}All servers stopped.{RESET}")
    sys.exit(0)


def main():
    signal.signal(signal.SIGINT, cleanup)
    signal.signal(signal.SIGTERM, cleanup)

    script_dir = os.path.dirname(os.path.abspath(__file__))

    print(f"{BOLD}Starting SSO/OIDC Demo Servers{RESET}\n")

    servers = [
        ("Identity Provider (IdP)", "identity_provider.py", 10000),
        ("Email App (SP 1)", "service_provider_app1.py", 10001),
        ("Calendar App (SP 2)", "service_provider_app2.py", 10002),
    ]

    for name, script, port in servers:
        print(f"{CYAN}Starting {name} on http://localhost:{port} ...{RESET}")
        proc = subprocess.Popen(
            [sys.executable, os.path.join(script_dir, script)],
            cwd=script_dir,
        )
        processes.append(proc)

    print(f"\n{GREEN}All three servers are running!{RESET}")
    print(f"\n{BOLD}To experience SSO:{RESET}")
    print(f"  1. Open http://localhost:10001 (Email App)")
    print(f"  2. Click 'Sign in with SSO' — you'll log in at the IdP")
    print(f"  3. Open http://localhost:10002 (Calendar App)")
    print(f"  4. Click 'Sign in with SSO' — you're already logged in! No password!")
    print(f"\n{BOLD}Swagger UIs:{RESET}")
    print(f"  IdP:          http://localhost:10000/docs")
    print(f"  Email App:    http://localhost:10001/docs")
    print(f"  Calendar App: http://localhost:10002/docs")
    print(f"\nPress Ctrl+C to stop all servers.\n")

    try:
        for p in processes:
            p.wait()
    except KeyboardInterrupt:
        cleanup()


if __name__ == "__main__":
    main()
