#!/usr/bin/env python3
"""
demo/run_server.py
==================
Starts the CryptoVault server and optionally the monitor dashboard.
"""

import sys
import os
import argparse
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

def main():
    parser = argparse.ArgumentParser(description='CryptoVault Server')
    parser.add_argument('--host', default='0.0.0.0', help='Server host')
    parser.add_argument('--port', type=int, default=9443, help='Server port')
    parser.add_argument('--monitor-port', type=int, help='Start dashboard on this port')
    args = parser.parse_args()

    # Start dashboard if requested
    if args.monitor_port:
        from monitor.dashboard import start_dashboard
        start_dashboard(port=args.monitor_port)
        print(f"[*] Dashboard started on http://localhost:{args.monitor_port}")

    from network.server import CryptoVaultServer

    print(f"\n[*] Starting CryptoVault Server on {args.host}:{args.port}")
    server = CryptoVaultServer(host=args.host, port=args.port)
    server.initialize()
    
    try:
        server.start()
    except KeyboardInterrupt:
        print("\n[*] Shutting down server...")
    finally:
        server.stop()

if __name__ == '__main__':
    main()
