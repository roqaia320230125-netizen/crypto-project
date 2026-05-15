"""
core/performance.py
===================
Benchmarks all CryptoVault algorithms for computational and communication cost.
Run standalone: python -m core.performance
"""

import os
import time
import tracemalloc
from typing import List, Dict, Any, Tuple

from rich.console import Console
from rich.table import Table
from monitor.event_bus import get_event_bus

__all__ = ['PerformanceBenchmark', 'run_all_benchmarks']


def _get_key_bits(default: int = 512) -> int:
    bits_env = os.getenv('CRYPTOVAULT_KEY_BITS')
    if bits_env:
        try:
            return int(bits_env)
        except ValueError:
            return default
    return default


def _measure_peak_kib(func) -> Tuple[Any, float, float]:
    """Return (result, elapsed_ms, peak_kib) for a callable."""
    tracemalloc.start()
    t0 = time.perf_counter()
    result = func()
    elapsed_ms = (time.perf_counter() - t0) * 1000
    _current, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    return result, elapsed_ms, peak / 1024.0


def benchmark_rc5(data_sizes: List[int] = None) -> Dict[str, Any]:
    """Benchmark RC5-CBC encrypt + decrypt at multiple data sizes."""
    from algorithms.rc5 import rc5_encrypt_cbc, rc5_decrypt_cbc
    if data_sizes is None:
        data_sizes = [64, 256, 1024, 4096, 16384, 65536]
    key = os.urandom(16)
    results = []
    for size in data_sizes:
        data = os.urandom(size)
        ct, enc_time, enc_peak_kib = _measure_peak_kib(lambda: rc5_encrypt_cbc(data, key))
        _, dec_time, dec_peak_kib = _measure_peak_kib(lambda: rc5_decrypt_cbc(ct, key))
        results.append({
            'plaintext_bytes': size,
            'ciphertext_bytes': len(ct),
            'overhead_bytes': len(ct) - size,
            'encrypt_ms': round(enc_time, 4),
            'decrypt_ms': round(dec_time, 4),
            'enc_peak_kib': round(enc_peak_kib, 2),
            'dec_peak_kib': round(dec_peak_kib, 2),
            'throughput_mbps': round((size / 1024 / 1024) / (enc_time / 1000), 3)
            if enc_time > 0 else 0,
        })
    report = {'algorithm': 'RC5-32/12/16-CBC', 'results': results}
    event_data = {k: v for k, v in report.items() if k != 'algorithm'}
    get_event_bus().emit('PERF_SAMPLE', report['algorithm'], **event_data)
    return report


def benchmark_xtea(data_sizes: List[int] = None) -> Dict[str, Any]:
    """Benchmark XTEA-CBC encrypt + decrypt at multiple data sizes."""
    from algorithms.xtea import xtea_encrypt_cbc, xtea_decrypt_cbc
    if data_sizes is None:
        data_sizes = [64, 256, 1024, 4096, 16384, 65536]
    key = os.urandom(16)
    results = []
    for size in data_sizes:
        data = os.urandom(size)
        ct, enc_time, enc_peak_kib = _measure_peak_kib(lambda: xtea_encrypt_cbc(data, key))
        _, dec_time, dec_peak_kib = _measure_peak_kib(lambda: xtea_decrypt_cbc(ct, key))
        results.append({
            'plaintext_bytes': size,
            'ciphertext_bytes': len(ct),
            'overhead_bytes': len(ct) - size,
            'encrypt_ms': round(enc_time, 4),
            'decrypt_ms': round(dec_time, 4),
            'enc_peak_kib': round(enc_peak_kib, 2),
            'dec_peak_kib': round(dec_peak_kib, 2),
            'throughput_mbps': round((size / 1024 / 1024) / (enc_time / 1000), 3)
            if enc_time > 0 else 0,
        })
    report = {'algorithm': 'XTEA-CBC', 'results': results}
    event_data = {k: v for k, v in report.items() if k != 'algorithm'}
    get_event_bus().emit('PERF_SAMPLE', report['algorithm'], **event_data)
    return report


def benchmark_elgamal(key_bits: int = 512) -> Dict[str, Any]:
    from algorithms.elgamal import generate_elgamal_keys, elgamal_encrypt, elgamal_decrypt
    (pub, priv), keygen_ms, keygen_peak_kib = _measure_peak_kib(
        lambda: generate_elgamal_keys(bits=key_bits)
    )
    m = 123456789
    (c1, c2), enc_ms, enc_peak_kib = _measure_peak_kib(
        lambda: elgamal_encrypt(m, pub)
    )
    _, dec_ms, dec_peak_kib = _measure_peak_kib(
        lambda: elgamal_decrypt(c1, c2, priv)
    )
    p = pub[0]
    report = {
        'algorithm': f'ElGamal-{key_bits}',
        'key_bits': key_bits,
        'keygen_ms': round(keygen_ms, 2),
        'encrypt_ms': round(enc_ms, 4),
        'decrypt_ms': round(dec_ms, 4),
        'keygen_peak_kib': round(keygen_peak_kib, 2),
        'encrypt_peak_kib': round(enc_peak_kib, 2),
        'decrypt_peak_kib': round(dec_peak_kib, 2),
        'ciphertext_bytes': (p.bit_length() // 8) * 2,
    }
    event_data = {k: v for k, v in report.items() if k != 'algorithm'}
    get_event_bus().emit('PERF_SAMPLE', report['algorithm'], **event_data)
    return report


def benchmark_kyber() -> Dict[str, Any]:
    from algorithms.kyber import kyber_keygen, kyber_encapsulate, kyber_decapsulate
    (pk, sk), keygen_ms, keygen_peak_kib = _measure_peak_kib(kyber_keygen)
    (ct, ss), enc_ms, enc_peak_kib = _measure_peak_kib(lambda: kyber_encapsulate(pk))
    _, dec_ms, dec_peak_kib = _measure_peak_kib(lambda: kyber_decapsulate(ct, sk))
    report = {
        'algorithm': 'Kyber-512 (simplified)',
        'keygen_ms': round(keygen_ms, 2),
        'encapsulate_ms': round(enc_ms, 2),
        'decapsulate_ms': round(dec_ms, 2),
        'keygen_peak_kib': round(keygen_peak_kib, 2),
        'encapsulate_peak_kib': round(enc_peak_kib, 2),
        'decapsulate_peak_kib': round(dec_peak_kib, 2),
        'ciphertext_bytes': len(ct),
        'shared_secret_bytes': len(ss),
    }
    event_data = {k: v for k, v in report.items() if k != 'algorithm'}
    get_event_bus().emit('PERF_SAMPLE', report['algorithm'], **event_data)
    return report


def benchmark_comm_costs() -> Dict[str, Any]:
    """Estimate full-system communication costs for a single handshake + data message."""
    from core.certificate_authority import CertificateAuthority
    from algorithms.elgamal import generate_elgamal_keys
    from algorithms.kyber import kyber_keygen, kyber_encapsulate
    from algorithms.rc5 import rc5_encrypt_cbc
    from network.protocol import (
        make_hello, make_server_cert, make_client_cert,
        make_key_exchange, make_ready, make_data,
        serialize_kyber_public_key, frame_message,
    )

    session_id = 'bench01'
    key_bits = _get_key_bits(256)
    ca = CertificateAuthority(key_bits=key_bits)
    ca.initialize()

    server_pub, _ = generate_elgamal_keys(bits=key_bits)
    client_pub, _ = generate_elgamal_keys(bits=key_bits)
    server_cert = ca.issue_certificate('bank_server', server_pub)
    client_cert = ca.issue_certificate('bench_client', client_pub)

    kyber_pub, _ = kyber_keygen()
    ct, _ss = kyber_encapsulate(kyber_pub)

    hello = make_hello(session_id, ['RC5', 'XTEA'], 'benchmark_client')
    server_cert_msg = make_server_cert(session_id, server_cert.to_dict())
    client_cert_msg = make_client_cert(session_id, client_cert.to_dict())
    key_pub_msg = make_key_exchange(
        session_id,
        kyber_pubkey_dict=serialize_kyber_public_key(kyber_pub),
    )
    key_ct_msg = make_key_exchange(session_id, kyber_ciphertext_hex=ct.hex())
    ready_msg = make_ready(session_id, 'RC5')

    sample_key = os.urandom(16)
    sample_pt = os.urandom(64)
    sample_ct = rc5_encrypt_cbc(sample_pt, sample_key)
    data_msg = make_data(session_id, sample_ct.hex(), sample_ct[:8].hex(), 1, 'RC5')

    sizes = {
        'HELLO': len(frame_message(hello)),
        'SERVER_CERT': len(frame_message(server_cert_msg)),
        'CLIENT_CERT': len(frame_message(client_cert_msg)),
        'KEY_EXCHANGE_PUB': len(frame_message(key_pub_msg)),
        'KEY_EXCHANGE_CT': len(frame_message(key_ct_msg)),
        'READY': len(frame_message(ready_msg)),
    }
    handshake_bytes = sum(sizes.values())
    data_bytes = len(frame_message(data_msg))

    report = {
        'algorithm': 'System Communication Cost',
        'handshake_bytes': handshake_bytes,
        'handshake_breakdown': sizes,
        'data_message_bytes': data_bytes,
        'data_plaintext_bytes': len(sample_pt),
        'data_ciphertext_bytes': len(sample_ct),
    }
    event_data = {k: v for k, v in report.items() if k != 'algorithm'}
    get_event_bus().emit('PERF_SAMPLE', 'Comm-Cost', **event_data)
    return report


def compare_all() -> Dict[str, Any]:
    """Run all benchmarks and return a comparison report."""
    report = {
        'rc5': benchmark_rc5(),
        'xtea': benchmark_xtea(),
        'elgamal': benchmark_elgamal(key_bits=_get_key_bits(512)),
        'kyber': benchmark_kyber(),
        'comm': benchmark_comm_costs(),
    }
    return report


def print_report(report: Dict[str, Any]):
    """Pretty-print the comparison report using rich tables."""
    console = Console()
    console.print('\n[bold]CRYPTOVAULT PERFORMANCE REPORT[/bold]')

    for algo_key, data in report.items():
        title = data.get('algorithm', algo_key.upper())
        console.print(f"\n[bold]{title}[/bold]")
        if 'results' in data:
            table = Table(show_header=True, header_style='bold')
            table.add_column('Plaintext')
            table.add_column('Ciphertext')
            table.add_column('Overhead')
            table.add_column('Enc (ms)')
            table.add_column('Dec (ms)')
            table.add_column('MB/s')
            if data['results'] and 'enc_peak_kib' in data['results'][0]:
                table.add_column('Enc KiB')
                table.add_column('Dec KiB')
            for r in data['results']:
                row = [
                    str(r['plaintext_bytes']),
                    str(r['ciphertext_bytes']),
                    str(r['overhead_bytes']),
                    f"{r['encrypt_ms']:.4f}",
                    f"{r['decrypt_ms']:.4f}",
                    f"{r['throughput_mbps']:.2f}",
                ]
                if 'enc_peak_kib' in r:
                    row.append(f"{r['enc_peak_kib']:.2f}")
                    row.append(f"{r['dec_peak_kib']:.2f}")
                table.add_row(*row)
            console.print(table)
        elif 'handshake_bytes' in data:
            table = Table(show_header=True, header_style='bold')
            table.add_column('Message')
            table.add_column('Bytes')
            for name, size in data.get('handshake_breakdown', {}).items():
                table.add_row(name, str(size))
            table.add_row('TOTAL_HANDSHAKE', str(data['handshake_bytes']))
            table.add_row('DATA_MESSAGE', str(data['data_message_bytes']))
            table.add_row('DATA_PLAINTEXT', str(data['data_plaintext_bytes']))
            table.add_row('DATA_CIPHERTEXT', str(data['data_ciphertext_bytes']))
            console.print(table)
        else:
            table = Table(show_header=True, header_style='bold')
            table.add_column('Metric')
            table.add_column('Value')
            for k, v in data.items():
                if k == 'algorithm':
                    continue
                table.add_row(str(k), str(v))
            console.print(table)


class PerformanceBenchmark:
    """Benchmark runner with rich output and EventBus emission."""

    def run_all(self) -> Dict[str, Any]:
        return compare_all()

    def print_report(self, report: Dict[str, Any]):
        print_report(report)


def run_all_benchmarks() -> Dict[str, Any]:
    benchmark = PerformanceBenchmark()
    return benchmark.run_all()


if __name__ == '__main__':
    report = compare_all()
    print_report(report)
