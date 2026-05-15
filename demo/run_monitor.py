#!/usr/bin/env python3
"""
demo/run_monitor.py
===================
Standalone monitor dashboard launcher.
Opens the real-time browser dashboard for CryptoVault.

Usage:
    python demo/run_monitor.py
    python demo/run_monitor.py --port 5000

Then open: http://localhost:5000
"""

import sys
import os
import time
import argparse
import webbrowser

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def main():
    parser = argparse.ArgumentParser(description='CryptoVault Monitor Dashboard')
    parser.add_argument('--port', type=int, default=5000, help='Port for dashboard (default: 5000)')
    parser.add_argument('--no-browser', action='store_true', help='Do not open browser automatically')
    args = parser.parse_args()

    print("\n" + "=" * 55)
    print("  CryptoVault Live Monitor Dashboard")
    print("=" * 55)
    print(f"\n  Starting on port {args.port}...")

    from monitor.dashboard import start_dashboard
    start_dashboard(port=args.port)

    url = f"http://localhost:{args.port}"
    print(f"\n  ✓ Dashboard running at: {url}")
    print("\n  PANELS:")
    print("  ├─ 1. Active Sessions        (live session table)")
    print("  ├─ 2. Handshake Viewer       (step-by-step TLS-style trace)")
    print("  ├─ 3. Live Event Feed        (all crypto operations)")
    print("  ├─ 4. Key Management         (session keys + rotation)")
    print("  ├─ 5. Certificate Authority  (issued certs + status)")
    print("  ├─ 6. Performance Charts     (RC5 vs XTEA vs ElGamal vs Kyber)")
    print("  └─ 7. Algorithm Inspector    (click any event for internal state)")
    print("\n  Press Ctrl+C to stop.\n")

    if not args.no_browser:
        time.sleep(1.2)
        webbrowser.open(url)

    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        print("\n[Monitor] Shutting down.")


if __name__ == '__main__':
    main()
