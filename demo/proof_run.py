#!/usr/bin/env python3
"""
demo/proof_run.py
=================
Automated proof run of the CryptoVault system.
Executes the server, client, key rotation, and file vault tests as a single flow.
"""

import os
import sys
import time
import subprocess
import threading

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

def run_proof():
    print("="*60)
    print(" CryptoVault Automated Proof Run")
    print("="*60)
    
    os.environ['CRYPTOVAULT_KEY_BITS'] = '256'
    python_exe = sys.executable

    # 1. Start Server
    print("\n[1] Starting Server (Terminal 1 equivalent)...")
    server_cmd = [python_exe, "demo/run_server.py", "--port", "9443", "--monitor-port", "5000"]
    server_proc = subprocess.Popen(server_cmd)
    
    print("  Waiting for server to initialize (may take ~10s for keys)...")
    import socket
    for _ in range(60):
        try:
            with socket.create_connection(('127.0.0.1', 9443), timeout=1):
                break
        except (ConnectionRefusedError, socket.timeout, OSError):
            time.sleep(1)
    else:
        print("  [ERROR] Server failed to start.")
        server_proc.terminate()
        return

    try:
        from network.client import CryptoVaultClient
        
        # 2. RC5 Client Handshake
        print("\n[2] Connecting Client 1 (RC5)...")
        client_rc5 = CryptoVaultClient('alice_rc5', supported_algos=['RC5'])
        client_rc5.connect('127.0.0.1', 9443)
        client_rc5.send("hello from RC5")

        # 3. XTEA Client Handshake
        print("\n[3] Connecting Client 2 (XTEA)...")
        client_xtea = CryptoVaultClient('bob_xtea', supported_algos=['XTEA'])
        client_xtea.connect('127.0.0.1', 9443)
        client_xtea.send("hello from XTEA")

        # 4. Data-at-rest proof
        print("\n[4] Data-at-rest proof (FileVault)...")
        from storage.file_vault import encrypt_file, decrypt_file
        with open('sample.txt', 'wb') as f:
            f.write(b'hello' * 200)
        key = os.urandom(16)
        enc_stats = encrypt_file('sample.txt', 'sample.cvault', key, 'RC5')
        print(f"  Encrypted sample.txt -> sample.cvault (RC5). Stats: {enc_stats['time_ms']:.2f}ms")
        dec_stats = decrypt_file('sample.cvault', 'sample.dec', key)
        print(f"  Decrypted sample.cvault -> sample.dec. Stats: {dec_stats['time_ms']:.2f}ms")

        # 5. Performance Report
        print("\n[5] Performance Report...")
        subprocess.run([python_exe, "-m", "core.performance"], env=os.environ)

        print("\n" + "="*60)
        print(" All proofs initialized! The dashboard is running at http://localhost:5000")
        print(" The clients are currently ACTIVE. You can send messages to them.")
        print(" Commands:")
        print("   type 'rc5 <msg>'  to send via RC5 client")
        print("   type 'xtea <msg>' to send via XTEA client")
        print("   type 'bench'      to run 10 messages on both")
        print("   type 'rot'        to trigger key rotation on RC5 client (sends 100 msgs)")
        print("   type 'quit'       to exit and shut down server")
        print("="*60)
        
        while True:
            try:
                cmd = input("\nProofRun> ").strip()
                if not cmd:
                    continue
                if cmd.lower() in ('quit', 'exit'):
                    break
                elif cmd.lower().startswith('rc5 '):
                    msg = cmd[4:]
                    resp = client_rc5.send(msg)
                    print(f"  RC5 Client -> Server -> {resp}")
                elif cmd.lower().startswith('xtea '):
                    msg = cmd[5:]
                    resp = client_xtea.send(msg)
                    print(f"  XTEA Client -> Server -> {resp}")
                elif cmd.lower() == 'bench':
                    print("  Benchmarking RC5...")
                    for i in range(10): client_rc5.send(f"bench {i}")
                    print("  Benchmarking XTEA...")
                    for i in range(10): client_xtea.send(f"bench {i}")
                    print("  Done.")
                elif cmd.lower() == 'rot':
                    print("  Sending 100 messages to RC5 client to trigger rotation...")
                    for i in range(100): client_rc5.send(f"rot {i}")
                    print("  Rotation triggered. Check the dashboard.")
                else:
                    print("  Unknown command.")
            except EOFError:
                break
            except Exception as e:
                print(f"  Error: {e}")

        client_rc5.disconnect()
        client_xtea.disconnect()

    finally:
        print("\n[*] Shutting down server...")
        server_proc.terminate()
        server_proc.wait()
        print("="*60)
        print(" Proof Run Complete")
        print("="*60)

if __name__ == '__main__':
    run_proof()
