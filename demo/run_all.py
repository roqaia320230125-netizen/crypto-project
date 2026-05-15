#!/usr/bin/env python3
"""
demo/run_all.py
================
Single command runner for benchmarks, tests, and a quick demo session.

Usage:
    python demo/run_all.py
    python demo/run_all.py --no-demo
    python demo/run_all.py --monitor --key-bits 256
    python demo/run_all.py --pytest-args -k full_session -v
"""

import argparse
import os
import subprocess
import sys
import threading
import time

# Add project root to path
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def _run_subprocess(label: str, args: list, env: dict, stop_on_fail: bool) -> int:
    print("\n" + "=" * 70)
    print(label)
    print("=" * 70)
    print(" ".join(args))
    start = time.time()
    result = subprocess.run(args, env=env)
    elapsed = time.time() - start
    print(f"[{label}] Exit code: {result.returncode} ({elapsed:.1f}s)")
    if result.returncode != 0 and stop_on_fail:
        raise SystemExit(result.returncode)
    return result.returncode


def _run_demo(host: str, port: int, monitor_port: int, with_monitor: bool):
    if with_monitor:
        from monitor.dashboard import start_dashboard
        start_dashboard(port=monitor_port)

    from network.server import CryptoVaultServer
    from network.client import CryptoVaultClient

    print("\n" + "=" * 70)
    print("Demo Session")
    print("=" * 70)

    server = CryptoVaultServer(host=host, port=port)
    server.initialize()
    thread = threading.Thread(target=server.start, daemon=True)
    thread.start()
    time.sleep(0.5)

    client = CryptoVaultClient(client_name='run_all_client')
    try:
        client.connect(host=host, port=port)
        messages = [
            "Hello from run_all",
            "Balance inquiry",
            "Transfer 10 to account 007",
        ]
        for msg in messages:
            response = client.send(msg)
            print(f"[Demo] {msg} -> {response}")
    finally:
        try:
            client.disconnect()
        except Exception:
            pass
        server.stop()
        time.sleep(0.2)


def main() -> int:
    parser = argparse.ArgumentParser(description='CryptoVault full runner')
    parser.add_argument('--no-bench', action='store_true', help='Skip performance benchmarks')
    parser.add_argument('--no-tests', action='store_true', help='Skip pytest run')
    parser.add_argument('--no-demo', action='store_true', help='Skip demo server/client run')
    parser.add_argument('--monitor', action='store_true', help='Start monitor dashboard during demo')
    parser.add_argument('--host', default='127.0.0.1', help='Demo server host (default: 127.0.0.1)')
    parser.add_argument('--port', type=int, default=9443, help='Demo server port (default: 9443)')
    parser.add_argument('--monitor-port', type=int, default=5000, help='Monitor port (default: 5000)')
    parser.add_argument('--key-bits', type=int, default=256, help='ElGamal key size for CA/server/client')
    parser.add_argument('--keep-going', action='store_true', help='Continue even if a step fails')
    parser.add_argument('--pytest-args', nargs=argparse.REMAINDER, default=[],
                        help='Extra pytest args after --pytest-args')
    args = parser.parse_args()

    os.environ['CRYPTOVAULT_KEY_BITS'] = str(args.key_bits)
    print(f"[RunAll] Using CRYPTOVAULT_KEY_BITS={args.key_bits}")

    env = os.environ.copy()
    stop_on_fail = not args.keep_going

    if not args.no_bench:
        _run_subprocess(
            'Performance Benchmarks',
            [sys.executable, '-m', 'core.performance'],
            env=env,
            stop_on_fail=stop_on_fail,
        )

    if not args.no_tests:
        pytest_cmd = [sys.executable, '-m', 'pytest', 'tests/', '-v', '-s']
        if args.pytest_args:
            pytest_cmd.extend(args.pytest_args)
        _run_subprocess('Pytest', pytest_cmd, env=env, stop_on_fail=stop_on_fail)

    if not args.no_demo:
        _run_demo(args.host, args.port, args.monitor_port, args.monitor)

    print("\n[RunAll] Done.")
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
