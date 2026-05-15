#!/usr/bin/env python3
"""
demo/run_client.py
==================
CryptoVault interactive client — connects to the bank server,
performs a full cryptographic handshake, then lets you type messages.

Usage:
    python demo/run_client.py                          # connect to localhost:9443
    python demo/run_client.py --host 192.168.1.5      # connect to remote server
    python demo/run_client.py --host localhost --port 9443 --name alice

Commands once connected:
    Type any message and press Enter to send it encrypted.
    Type 'quit' or 'exit' to disconnect.
    Type 'key'   to show the current session key.
    Type 'info'  to show session information.
    Type 'bench' to run a quick 10-message timing benchmark.
"""

import sys
import os
import time
import argparse

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def print_crypto_info(client):
    """Pretty-print the current session's crypto details."""
    print("\n┌─────────────────────────────────────────────────────┐")
    print("│  SESSION CRYPTO INFORMATION                         │")
    print("├─────────────────────────────────────────────────────┤")
    print(f"│  Session ID:    {client.session_id:<36} │")
    print(f"│  Algorithm:     {client.algorithm:<36} │")
    print(f"│  Session Key:   {client.session_key.hex():<36} │")
    print(f"│  Messages sent: {client.msg_count:<36} │")
    print(f"│  Certificate:   serial={client.client_cert.serial:<30}│")
    print("└─────────────────────────────────────────────────────┘\n")


def run_benchmark(client):
    """Send 10 messages and measure average encryption+RTT time."""
    print("\n[Benchmark] Sending 10 messages...")
    times = []
    for i in range(10):
        msg = f"Benchmark message number {i:04d} — timing test"
        t0 = time.perf_counter()
        response = client.send(msg)
        elapsed = (time.perf_counter() - t0) * 1000
        times.append(elapsed)
        print(f"  [{i+1:2}/10] {elapsed:.2f}ms → {response[:40]}...")
    avg = sum(times) / len(times)
    print(f"\n  Average RTT: {avg:.2f}ms | Min: {min(times):.2f}ms | Max: {max(times):.2f}ms\n")


def main():
    parser = argparse.ArgumentParser(description='CryptoVault Interactive Client')
    parser.add_argument('--host', default='localhost',    help='Server host')
    parser.add_argument('--port', type=int, default=9443, help='Server port')
    parser.add_argument('--name', default='bank_client',  help='Client name (for certificate)')
    args = parser.parse_args()

    print("\n" + "=" * 60)
    print("  CryptoVault Client")
    print(f"  Connecting to {args.host}:{args.port} as '{args.name}'")
    print("=" * 60)

    from network.client import CryptoVaultClient

    client = CryptoVaultClient(client_name=args.name)

    print("\n[*] Performing cryptographic handshake...")
    print("    (Kyber-512 key encapsulation + ElGamal certificate authentication)")
    t0 = time.time()
    try:
        client.connect(host=args.host, port=args.port)
    except ConnectionRefusedError:
        print(f"\n[ERROR] Could not connect to {args.host}:{args.port}")
        print("        Make sure the server is running: python demo/run_server.py")
        sys.exit(1)
    elapsed = time.time() - t0

    print(f"\n✓ Handshake complete in {elapsed:.2f}s!")
    print_crypto_info(client)

    print("Type a message and press Enter. Commands: 'key', 'info', 'bench', 'quit'\n")

    # ── Interactive loop ──────────────────────────────────────────────
    try:
        while True:
            try:
                user_input = input(f"[{client.session_id[:6]}] You: ").strip()
            except EOFError:
                break

            if not user_input:
                continue

            if user_input.lower() in ('quit', 'exit', 'q'):
                print("[*] Disconnecting...")
                break

            if user_input.lower() == 'key':
                print(f"    Session key: {client.session_key.hex()}")
                print(f"    Algorithm:   {client.algorithm}")
                print(f"    Messages:    {client.msg_count}")
                continue

            if user_input.lower() == 'info':
                print_crypto_info(client)
                continue

            if user_input.lower() == 'bench':
                run_benchmark(client)
                continue

            # Send encrypted message
            t0 = time.perf_counter()
            response = client.send(user_input)
            elapsed_ms = (time.perf_counter() - t0) * 1000
            print(f"    Server:     {response}")
            print(f"    [⏱ {elapsed_ms:.2f}ms | key: {client.session_key.hex()[:12]}... | #{client.msg_count}]")

    except KeyboardInterrupt:
        print("\n[*] Interrupted.")

    client.disconnect()
    print("[*] Disconnected. Goodbye.")


if __name__ == '__main__':
    main()
