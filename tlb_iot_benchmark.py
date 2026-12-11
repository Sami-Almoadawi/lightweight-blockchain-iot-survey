#!/usr/bin/env python3
"""
TLB-IoT Reference Protocol Implementation & Empirical Cryptographic Benchmark.

Exercises the wire encodings and selected cryptographic operations described in
Section 9 ("TLB-IoT: a modular tiered framework") of:
  "Lightweight Blockchain for Resource-Constrained IoT: A Survey"

Operations benchmarked (with end-to-end cryptographic verification & tamper tests):
  1. Legacy Ascon-128a AEAD encryption (pre-standard variant) with fixed 16-byte nonce
     (tenant_id || device_id || key_epoch || seq) and context associated data.
  2. Domain-separated SHA-256 Merkle tree construction & inclusion-proof verification
     for m = 17 leaves (d = 5, 200-device building profile) and m = 1,667 leaves
     (d = 11, 20,000-device profile).
  3. Classical Ed25519 (RFC 8032, OpenSSL C-backed) endpoint upload & 3-of-4 quorum
     receipt generation/verification (104 B upload, 401 B / 593 B / 273 B receipts).
  4. Post-quantum ML-DSA-44 (NIST FIPS 204) endpoint upload & 3-of-4 quorum receipt
     generation/verification (2,460 B upload, 7,469 B receipt).
  5. Exact RFC 4944 / IEEE 802.15.4 fragmentation and CC2420 radio airtime model.

Note on measurement boundary:
  Timings and peak Python heap allocations (tracemalloc) are measured on the host
  reference CPU (reported in output metadata) to quantify relative cryptographic
  overhead and verify byte-exact protocol correctness. Radio airtime energy is
  computed analytically from the exact wire lengths under the RFC 4944 / CC2420
  profile (V = 3.0 V, R = 250 kb/s, I_tx = 17.4 mA, I_rx = 18.8 mA).
"""

import csv
import hashlib
import math
import os
import platform
import statistics
import struct
import time
import tracemalloc
import ascon
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from dilithium_py.ml_dsa import ML_DSA_44

# =============================================================================
# 1. Exact RFC 4944 / IEEE 802.15.4 Framing & Radio Airtime Model (from Sec. 9)
# =============================================================================
def packet_frames(app_bytes: int) -> list[int]:
    left = 48 + app_bytes
    if 1 + left <= 81:
        return [6 + 46 + 1 + left]
    first = 72
    frames = [6 + 46 + 4 + 1 + first]
    left -= first
    while left > 76:
        frames.append(6 + 46 + 5 + 72)
        left -= 72
    return frames + [6 + 46 + 5 + left]

def frame_sizes(message_bytes: int) -> list[int]:
    chunks = (
        [message_bytes]
        if message_bytes <= 960
        else [min(960, message_bytes - i) + 8 for i in range(0, message_bytes, 960)]
    )
    return [f for c in chunks for f in packet_frames(c)]

def radio_cost(message_bytes: int, current_ma: float) -> tuple[int, int, float]:
    frames = frame_sizes(message_bytes)
    air_bytes = sum(frames)
    energy_uj = 3.0 * (current_ma / 1000.0) * 8.0 * air_bytes / 250000.0 * 1e6
    return len(frames), air_bytes, round(energy_uj, 1)

# =============================================================================
# 2. Domain-Separated SHA-256 Merkle Tree (Power-of-Two Deterministic Padding)
# =============================================================================
LEAF_PREFIX = b"\x00TLB-LEAF\x00"
NODE_PREFIX = b"\x01TLB-NODE\x00"
PAD_LEAF = hashlib.sha256(b"\x02TLB-PAD\x00").digest()

def hash_leaf(envelope: bytes) -> bytes:
    return hashlib.sha256(LEAF_PREFIX + envelope).digest()

def hash_node(left: bytes, right: bytes) -> bytes:
    return hashlib.sha256(NODE_PREFIX + left + right).digest()

def build_merkle_tree(leaves: list[bytes]) -> tuple[bytes, list[list[bytes]]]:
    m = len(leaves)
    depth = math.ceil(math.log2(m)) if m > 1 else 1
    target = 1 << depth
    level = [hash_leaf(x) for x in leaves] + [PAD_LEAF] * (target - m)
    levels = [level]
    while len(level) > 1:
        level = [hash_node(level[i], level[i + 1]) for i in range(0, len(level), 2)]
        levels.append(level)
    return levels[-1][0], levels

def merkle_proof(levels: list[list[bytes]], index: int) -> list[bytes]:
    siblings = []
    idx = index
    for lvl in levels[:-1]:
        sib_idx = idx ^ 1
        siblings.append(lvl[sib_idx])
        idx //= 2
    return siblings

def verify_merkle_proof(envelope: bytes, index: int, siblings: list[bytes], expected_root: bytes) -> bool:
    cur = hash_leaf(envelope)
    idx = index
    for sib in siblings:
        if idx % 2 == 0:
            cur = hash_node(cur, sib)
        else:
            cur = hash_node(sib, cur)
        idx //= 2
    return cur == expected_root

# =============================================================================
# 3. TLB-IoT Wire Encodings (Section 9 wire profile)
# =============================================================================
CONTEXT_AD = b"TLB-IoT-v1|Building-A|Tenant-01|Epoch-01"
CERT_DOMAIN = b"TLB-CERT-v1|"

def encode_upload_ed25519(
    aead_key: bytes,
    sk: Ed25519PrivateKey,
    tenant_id: int,
    device_id: int,
    epoch: int,
    seq: int,
    payload_16b: bytes,
    explicit_nonce: bool = False,
) -> bytes:
    nonce = struct.pack(">IIII", tenant_id, device_id, epoch, seq)
    ct_and_tag = ascon.encrypt(aead_key, nonce, CONTEXT_AD, payload_16b, variant="Ascon-128a")
    assert len(ct_and_tag) == 32  # 16 B ciphertext + 16 B tag
    header = struct.pack(">II", device_id, seq)
    sign_input = CONTEXT_AD + header + ct_and_tag
    sig = sk.sign(sign_input)
    assert len(sig) == 64
    if explicit_nonce:
        return header + nonce + ct_and_tag + sig  # 8 + 16 + 32 + 64 = 120 B
    return header + ct_and_tag + sig              # 8 + 32 + 64 = 104 B

def encode_upload_mldsa44(
    aead_key: bytes,
    mldsa_sk: bytes,
    tenant_id: int,
    device_id: int,
    epoch: int,
    seq: int,
    payload_16b: bytes,
) -> bytes:
    nonce = struct.pack(">IIII", tenant_id, device_id, epoch, seq)
    ct_and_tag = ascon.encrypt(aead_key, nonce, CONTEXT_AD, payload_16b, variant="Ascon-128a")
    header = struct.pack(">II", device_id, seq)
    sign_input = CONTEXT_AD + header + ct_and_tag
    sig = ML_DSA_44.sign(mldsa_sk, sign_input)
    assert len(sig) == 2420
    return header + ct_and_tag + sig  # 8 + 32 + 2420 = 2,460 B

def encode_receipt(
    epoch: int,
    height: int,
    root: bytes,
    signer_bitmap: int,
    leaf_index: int,
    leaf_count: int,
    signatures: list[bytes],
    siblings: list[bytes],
) -> bytes:
    hdr = struct.pack(">IQ32sBHH", epoch, height, root, signer_bitmap, leaf_index, leaf_count)
    assert len(hdr) == 49
    return hdr + b"".join(signatures) + b"".join(siblings)

def verify_receipt_ed25519(
    receipt: bytes,
    envelope: bytes,
    validator_pks: list,
    quorum_q: int,
) -> bool:
    epoch, height, root, bitmap, leaf_idx, leaf_cnt = struct.unpack(">IQ32sBHH", receipt[:49])
    depth = math.ceil(math.log2(leaf_cnt)) if leaf_cnt > 1 else 1
    sig_end = 49 + quorum_q * 64
    sigs = [receipt[49 + i * 64 : 49 + (i + 1) * 64] for i in range(quorum_q)]
    sib_bytes = receipt[sig_end:]
    assert len(sib_bytes) == depth * 32
    siblings = [sib_bytes[i * 32 : (i + 1) * 32] for i in range(depth)]

    if not verify_merkle_proof(envelope, leaf_idx, siblings, root):
        return False

    cert_msg = CERT_DOMAIN + struct.pack(">IQH32s", epoch, height, leaf_cnt, root)
    signer_indices = [i for i in range(len(validator_pks)) if (bitmap >> i) & 1]
    if len(signer_indices) != quorum_q:
        return False
    try:
        for pk_i, sig in zip(signer_indices, sigs):
            validator_pks[pk_i].verify(sig, cert_msg)
    except Exception:
        return False
    return True

def verify_receipt_mldsa44(
    receipt: bytes,
    envelope: bytes,
    validator_pks: list[bytes],
    quorum_q: int,
) -> bool:
    epoch, height, root, bitmap, leaf_idx, leaf_cnt = struct.unpack(">IQ32sBHH", receipt[:49])
    depth = math.ceil(math.log2(leaf_cnt)) if leaf_cnt > 1 else 1
    sig_len = 2420
    sig_end = 49 + quorum_q * sig_len
    sigs = [receipt[49 + i * sig_len : 49 + (i + 1) * sig_len] for i in range(quorum_q)]
    sib_bytes = receipt[sig_end:]
    assert len(sib_bytes) == depth * 32
    siblings = [sib_bytes[i * 32 : (i + 1) * 32] for i in range(depth)]

    if not verify_merkle_proof(envelope, leaf_idx, siblings, root):
        return False

    cert_msg = CERT_DOMAIN + struct.pack(">IQH32s", epoch, height, leaf_cnt, root)
    signer_indices = [i for i in range(len(validator_pks)) if (bitmap >> i) & 1]
    if len(signer_indices) != quorum_q:
        return False
    for pk_i, sig in zip(signer_indices, sigs):
        if not ML_DSA_44.verify(validator_pks[pk_i], cert_msg, sig):
            return False
    return True

# =============================================================================
# 4. Statistical Benchmark Harness
# =============================================================================
def bench(name: str, fn, iterations: int, warmup: int = 10):
    for _ in range(warmup):
        fn()
    tracemalloc.start()
    fn()
    _, peak_bytes = tracemalloc.get_traced_memory()
    tracemalloc.stop()

    times_ms = []
    for _ in range(iterations):
        t0 = time.perf_counter_ns()
        fn()
        t1 = time.perf_counter_ns()
        times_ms.append((t1 - t0) / 1e6)

    times_ms.sort()
    n = len(times_ms)
    q1 = times_ms[int(0.25 * n)]
    q3 = times_ms[int(0.75 * n)]
    p95 = times_ms[int(0.95 * n)]
    p99 = times_ms[min(n - 1, int(0.99 * n))]
    return {
        "operation": name,
        "iterations": iterations,
        "median_ms": round(statistics.median(times_ms), 4),
        "mean_ms": round(statistics.mean(times_ms), 4),
        "sd_ms": round(statistics.stdev(times_ms), 4),
        "iqr_ms": round(q3 - q1, 4),
        "p95_ms": round(p95, 4),
        "p99_ms": round(p99, 4),
        "peak_heap_kib": round(peak_bytes / 1024.0, 2),
    }

def main():
    aead_key = os.urandom(16)
    payload_16b = struct.pack(">IIQd", 101, 42, 1797000000, 23.45)[:16]

    # Keys
    dev_ed_sk = Ed25519PrivateKey.generate()
    val_ed_sks = [Ed25519PrivateKey.generate() for _ in range(4)]
    val_ed_pks = [s.public_key() for s in val_ed_sks]

    dev_pq_pk, dev_pq_sk = ML_DSA_44.keygen()
    val_pq_pairs = [ML_DSA_44.keygen() for _ in range(4)]
    val_pq_pks = [p[0] for p in val_pq_pairs]
    val_pq_sks = [p[1] for p in val_pq_pairs]

    # Exact Wire-Format Verification (matching the Section 9 budget byte-for-byte)
    up_ed_104 = encode_upload_ed25519(aead_key, dev_ed_sk, 1, 17, 1, 1001, payload_16b, explicit_nonce=False)
    up_ed_120 = encode_upload_ed25519(aead_key, dev_ed_sk, 1, 17, 1, 1001, payload_16b, explicit_nonce=True)
    up_pq_2460 = encode_upload_mldsa44(aead_key, dev_pq_sk, 1, 17, 1, 1001, payload_16b)
    assert len(up_ed_104) == 104, len(up_ed_104)
    assert len(up_ed_120) == 120, len(up_ed_120)
    assert len(up_pq_2460) == 2460, len(up_pq_2460)

    # Build Merkle trees (m=17, d=5 and m=1667, d=11)
    leaves_17 = [up_ed_104] + [os.urandom(104) for _ in range(16)]
    root_17, levels_17 = build_merkle_tree(leaves_17)
    sibs_17 = merkle_proof(levels_17, 0)
    assert len(sibs_17) == 5

    leaves_1667 = [up_ed_104] + [os.urandom(104) for _ in range(1666)]
    root_1667, levels_1667 = build_merkle_tree(leaves_1667)
    sibs_1667 = merkle_proof(levels_1667, 0)
    assert len(sibs_1667) == 11

    cert_msg_17 = CERT_DOMAIN + struct.pack(">IQH32s", 1, 4200, 17, root_17)
    cert_msg_1667 = CERT_DOMAIN + struct.pack(">IQH32s", 1, 4200, 1667, root_1667)

    ed_sigs_17_q3 = [val_ed_sks[i].sign(cert_msg_17) for i in range(3)]
    ed_sigs_1667_q3 = [val_ed_sks[i].sign(cert_msg_1667) for i in range(3)]
    pq_sigs_17_q3 = [ML_DSA_44.sign(val_pq_sks[i], cert_msg_17) for i in range(3)]

    rcpt_central_273 = encode_receipt(1, 4200, root_17, 0b0001, 0, 17, [ed_sigs_17_q3[0]], sibs_17)
    rcpt_ed_401 = encode_receipt(1, 4200, root_17, 0b0111, 0, 17, ed_sigs_17_q3, sibs_17)
    rcpt_ed_593 = encode_receipt(1, 4200, root_1667, 0b0111, 0, 1667, ed_sigs_1667_q3, sibs_1667)
    rcpt_pq_7469 = encode_receipt(1, 4200, root_17, 0b0111, 0, 17, pq_sigs_17_q3, sibs_17)

    assert len(rcpt_central_273) == 273
    assert len(rcpt_ed_401) == 401
    assert len(rcpt_ed_593) == 593
    assert len(rcpt_pq_7469) == 7469

    # Functional & Tamper-Detection Assertions
    assert verify_receipt_ed25519(rcpt_central_273, up_ed_104, val_ed_pks, 1)
    assert verify_receipt_ed25519(rcpt_ed_401, up_ed_104, val_ed_pks, 3)
    assert verify_receipt_ed25519(rcpt_ed_593, up_ed_104, val_ed_pks, 3)
    assert verify_receipt_mldsa44(rcpt_pq_7469, up_ed_104, val_pq_pks, 3)

    tampered = bytearray(rcpt_ed_401)
    tampered[-1] ^= 0x01
    assert not verify_receipt_ed25519(bytes(tampered), up_ed_104, val_ed_pks, 3)

    print("ALL 7 WIRE-FORMAT LENGTH ASSERTIONS & CRYPTOGRAPHIC TAMPER TESTS PASSED.")
    print(f"Host: {platform.processor() or platform.machine()} | Python {platform.python_version()}")

    # Run Statistical Benchmarks
    results = []
    # Classical (1,000 iterations)
    r = bench("Endpoint upload: Ascon-128a + Ed25519 (104 B)",
              lambda: encode_upload_ed25519(aead_key, dev_ed_sk, 1, 17, 1, 1001, payload_16b, False), 1000)
    f, ab, ej = radio_cost(104, 17.4)
    r.update({"wire_bytes": 104, "frames_802154": f, "air_bytes": ab, "radio_energy_uj": ej})
    results.append(r)

    r = bench("Endpoint upload: Ascon-128a + Ed25519 explicit nonce (120 B)",
              lambda: encode_upload_ed25519(aead_key, dev_ed_sk, 1, 17, 1, 1001, payload_16b, True), 1000)
    f, ab, ej = radio_cost(120, 17.4)
    r.update({"wire_bytes": 120, "frames_802154": f, "air_bytes": ab, "radio_energy_uj": ej})
    results.append(r)

    r = bench("Receipt verify: Central signed log, 1x Ed25519 + d=5 Merkle (273 B)",
              lambda: verify_receipt_ed25519(rcpt_central_273, up_ed_104, val_ed_pks, 1), 1000)
    f, ab, ej = radio_cost(273, 18.8)
    r.update({"wire_bytes": 273, "frames_802154": f, "air_bytes": ab, "radio_energy_uj": ej})
    results.append(r)

    r = bench("Receipt verify: Classical 3-of-4 Ed25519 + d=5 Merkle (401 B)",
              lambda: verify_receipt_ed25519(rcpt_ed_401, up_ed_104, val_ed_pks, 3), 1000)
    f, ab, ej = radio_cost(401, 18.8)
    r.update({"wire_bytes": 401, "frames_802154": f, "air_bytes": ab, "radio_energy_uj": ej})
    results.append(r)

    r = bench("Receipt verify: Classical 3-of-4 Ed25519 + d=11 Merkle (593 B)",
              lambda: verify_receipt_ed25519(rcpt_ed_593, up_ed_104, val_ed_pks, 3), 1000)
    f, ab, ej = radio_cost(593, 18.8)
    r.update({"wire_bytes": 593, "frames_802154": f, "air_bytes": ab, "radio_energy_uj": ej})
    results.append(r)

    # Post-Quantum ML-DSA-44 (100 iterations, pure-Python NIST FIPS 204 reference implementation)
    r = bench("Endpoint upload: Ascon-128a + ML-DSA-44 (2,460 B)",
              lambda: encode_upload_mldsa44(aead_key, dev_pq_sk, 1, 17, 1, 1001, payload_16b), 100, warmup=5)
    f, ab, ej = radio_cost(2460, 17.4)
    r.update({"wire_bytes": 2460, "frames_802154": f, "air_bytes": ab, "radio_energy_uj": ej})
    results.append(r)

    r = bench("Receipt verify: PQ 3-of-4 ML-DSA-44 + d=5 Merkle (7,469 B)",
              lambda: verify_receipt_mldsa44(rcpt_pq_7469, up_ed_104, val_pq_pks, 3), 100, warmup=5)
    f, ab, ej = radio_cost(7469, 18.8)
    r.update({"wire_bytes": 7469, "frames_802154": f, "air_bytes": ab, "radio_energy_uj": ej})
    results.append(r)

    out_csv = os.environ.get("TLB_RESULTS", "tlb_iot_benchmark_results.csv")
    fieldnames = [
        "operation", "wire_bytes", "frames_802154", "air_bytes", "radio_energy_uj",
        "iterations", "median_ms", "mean_ms", "sd_ms", "iqr_ms", "p95_ms", "p99_ms", "peak_heap_kib"
    ]
    with open(out_csv, "w", newline="", encoding="utf-8") as f_out:
        w = csv.DictWriter(f_out, fieldnames=fieldnames)
        w.writeheader()
        for row in results:
            w.writerow(row)

    print("\n=== BENCHMARK RESULTS ===")
    for row in results:
        print(
            f"{row['operation']:65s} | {row['wire_bytes']:5d} B | {row['frames_802154']:3d} fr | "
            f"{row['radio_energy_uj']:7.1f} uJ | med={row['median_ms']:7.4f} ms | "
            f"p95={row['p95_ms']:7.4f} ms | heap={row['peak_heap_kib']:6.2f} KiB"
        )

if __name__ == "__main__":
    main()