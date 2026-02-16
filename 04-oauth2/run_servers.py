"""
OAuth2 Server Launcher
======================
Starts both the Authorization Server and Resource Server.

Usage:
    python run_servers.py

This starts:
  - Authorization Server on http://localhost:9000
  - Resource Server on http://localhost:9001

Then run any of the demo scripts in another terminal:
  - python client_credentials_demo.py
  - python auth_code_flow_demo.py
  - python password_grant_demo.py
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

    print(f"{BOLD}Starting OAuth2 Demo Servers{RESET}\n")

    # Start Authorization Server
    print(f"{CYAN}Starting Authorization Server on http://localhost:9000 ...{RESET}")
    auth_proc = subprocess.Popen(
        [sys.executable, os.path.join(script_dir, "auth_server.py")],
        cwd=script_dir,
    )
    processes.append(auth_proc)

    # Start Resource Server
    print(f"{CYAN}Starting Resource Server on http://localhost:9001 ...{RESET}")
    resource_proc = subprocess.Popen(
        [sys.executable, os.path.join(script_dir, "resource_server.py")],
        cwd=script_dir,
    )
    processes.append(resource_proc)

    print(f"\n{GREEN}Both servers are running!{RESET}")
    print(f"\n{BOLD}Now run one of these demos in another terminal:{RESET}")
    print(f"  python client_credentials_demo.py   # Machine-to-machine (simplest)")
    print(f"  python auth_code_flow_demo.py        # Authorization Code + PKCE")
    print(f"  python password_grant_demo.py         # Password grant (deprecated)")
    print(f"\n{BOLD}Swagger UI:{RESET}")
    print(f"  Auth Server:     http://localhost:9000/docs")
    print(f"  Resource Server: http://localhost:9001/docs")
    print(f"\nPress Ctrl+C to stop both servers.\n")

    # Wait for processes
    try:
        for p in processes:
            p.wait()
    except KeyboardInterrupt:
        cleanup()


if __name__ == "__main__":
    main()
