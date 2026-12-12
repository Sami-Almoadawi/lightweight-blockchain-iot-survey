#!/usr/bin/env python3
"""TLB-IoT reference encoding and benchmark harness. See the reference specification.
Signatures share the native cryptography/OpenSSL backend. The legacy Ascon-128a
encoder is a Python implementation. Radio values are analytical airtime only.
Run in this directory with dependencies in requirements-benchmark.txt.
"""
import csv
import hashlib
import json
import math
import os
import platform
import random
import statistics
import struct
import sys
import time
from importlib.metadata import version
from itertools import count
from pathlib import Path
import ascon
import cryptography
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.backends.openssl.backend import backend
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA44PrivateKey, MLDSA44PublicKey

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
    mldsa_sk: MLDSA44PrivateKey,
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
    sig = mldsa_sk.sign(sign_input)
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
    if len(receipt) < 49:
        return False
    epoch, height, root, bitmap, leaf_idx, leaf_cnt = struct.unpack(">IQ32sBHH", receipt[:49])
    depth = math.ceil(math.log2(leaf_cnt)) if leaf_cnt > 1 else 1
    if not (0 <= leaf_idx < leaf_cnt and 1 <= quorum_q <= len(validator_pks)) or bitmap >> len(validator_pks):
        return False
    sig_end = 49 + quorum_q * 64
    sigs = [receipt[49 + i * 64 : 49 + (i + 1) * 64] for i in range(quorum_q)]
    sib_bytes = receipt[sig_end:]
    if len(sib_bytes) != depth * 32:
        return False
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
    except InvalidSignature:
        return False
    return True

def verify_receipt_mldsa44(
    receipt: bytes,
    envelope: bytes,
    validator_pks: list[MLDSA44PublicKey],
    quorum_q: int,
) -> bool:
    if len(receipt) < 49:
        return False
    epoch, height, root, bitmap, leaf_idx, leaf_cnt = struct.unpack(">IQ32sBHH", receipt[:49])
    depth = math.ceil(math.log2(leaf_cnt)) if leaf_cnt > 1 else 1
    sig_len = 2420
    if not (0 <= leaf_idx < leaf_cnt and 1 <= quorum_q <= len(validator_pks)) or bitmap >> len(validator_pks):
        return False
    sig_end = 49 + quorum_q * sig_len
    sigs = [receipt[49 + i * sig_len : 49 + (i + 1) * sig_len] for i in range(quorum_q)]
    sib_bytes = receipt[sig_end:]
    if len(sib_bytes) != depth * 32:
        return False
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
    except InvalidSignature:
        return False
    return True

def binomial_interval(values):
    """Distribution-free interval for the median of the block medians."""
    ordered = sorted(values)
    n = len(ordered)
    good = [i for i in range(n // 2) if 2 * sum(math.comb(n, j) for j in range(i + 1)) / 2**n <= .05]
    k = max(good, default=-1) + 1
    coverage = 1 - 2 * sum(math.comb(n, j) for j in range(k)) / 2**n
    return ordered[k], ordered[-k-1], coverage

def fixtures():
    symmetric_key = os.urandom(16)
    device = Ed25519PrivateKey.generate()
    pq_device = MLDSA44PrivateKey.generate()
    keys = [Ed25519PrivateKey.generate() for _ in range(4)]
    pq_keys = [MLDSA44PrivateKey.generate() for _ in range(4)]
    pub, pq_pub = [[sk.public_key() for sk in group] for group in (keys,pq_keys)]
    payload = struct.pack('>Qd', 1797000000, 23.45)
    sequence = count(1)
    def upload(explicit=False, pq=False):
        seq = next(sequence)
        if pq:
            return encode_upload_mldsa44(symmetric_key,pq_device,1,17,1,seq,payload)
        return encode_upload_ed25519(symmetric_key,device,1,17,1,seq,payload,explicit)
    u0,u1,uq = upload(), upload(True), upload(pq=True)
    for obj, key, size, shift in [(u0,device.public_key(),64,0),(u1,device.public_key(),64,16),(uq,pq_device.public_key(),2420,0)]:
        header,ct,signature = obj[:8],obj[8+shift:-size],obj[-size:]
        msg = CONTEXT_AD+header+ct
        key.verify(signature,msg)
        try:
            key.verify(bytes([signature[0]^1])+signature[1:],msg)
        except InvalidSignature:
            pass
        else:
            raise AssertionError('Corrupted origin signature accepted')
        device_id, seq = struct.unpack('>II',header)
        nonce = struct.pack('>IIII',1,device_id,1,seq)
        if shift:
            assert obj[8:24] == nonce
        assert ascon.decrypt(symmetric_key,nonce,CONTEXT_AD,ct,variant='Ascon-128a') == payload
    def receipt(n, signers):
        root,tree = build_merkle_tree([u0]+[os.urandom(104) for _ in range(n-1)])
        cert = CERT_DOMAIN+struct.pack('>IQH32s',1,4200,n,root)
        sigs = [s.sign(cert) for s in signers]
        return encode_receipt(1,4200,root,2**len(sigs)-1,0,n,sigs,merkle_proof(tree,0))
    objs = [receipt(17,keys[:1]),receipt(17,keys[:3]),receipt(1667,keys[:3]),receipt(17,pq_keys[:3])]
    def check(i, obj):
        if i==3:
            return verify_receipt_mldsa44(obj,u0,pq_pub,3)
        return verify_receipt_ed25519(obj,u0,pub,1 if i==0 else 3)
    for i,obj in enumerate(objs):
        assert check(i,obj)
        for j in (12,49,len(obj)-1):
            altered = bytearray(obj); altered[j] ^= 1
            assert not check(i,bytes(altered))
    wire = [u0,u1,objs[0],objs[1],objs[2],uq,objs[3]]
    assert list(map(len,wire)) == [104,120,273,401,593,2460,7469]
    return [upload, lambda:upload(True),lambda:check(0,objs[0]),lambda:check(1,objs[1]),lambda:check(2,objs[2]),lambda:upload(pq=True),lambda:check(3,objs[3])]

def main():
    out = Path(os.environ.get('TLB_OUT','.')); out.mkdir(exist_ok=True,parents=True)
    loops, blocks, warmup = 25, 41, 25
    seed = 20261212
    names = ['Ascon-128a + Ed25519 upload, derived nonce','Ascon-128a + Ed25519 upload, explicit nonce','Signed-log receipt, depth 5','Ed25519 quorum receipt, depth 5','Ed25519 quorum receipt, depth 11','Ascon-128a + ML-DSA-44 upload','ML-DSA-44 quorum receipt, depth 5']
    wire = [104,120,273,401,593,2460,7469]
    ops = fixtures()
    affinity = sorted(os.sched_getaffinity(0)) if hasattr(os,'sched_getaffinity') else []
    if affinity: os.sched_setaffinity(0,{affinity[0]})
    for op in ops:
        for _ in range(warmup): op()
    rng=random.Random(seed); rounds=list(range(len(ops))); samples=[[] for op in ops]
    for b in range(blocks):
        rng.shuffle(rounds)
        for i in rounds:
            times=[]
            for _ in range(loops):
                t0=time.perf_counter_ns(); result=ops[i](); elapsed=time.perf_counter_ns()-t0
                assert result
                times.append(elapsed)
            samples[i].append(times)
    def write_csv(name,rows):
        with (out/name).open('w',newline='',encoding='utf-8') as f:
            writer=csv.DictWriter(f,fieldnames=list(rows[0]));writer.writeheader();writer.writerows(rows)
    rows=[];raw=[]
    for i,name in enumerate(names):
        batches=samples[i]
        medians=[statistics.median(lst)/1e6 for lst in batches]
        lo,hi,coverage=binomial_interval(medians)
        individual=sorted(v/1e6 for block in batches for v in block)
        model=radio_cost(wire[i],17.4 if i in (0,1,5) else 18.8)
        rows.append(dict(operation=name, wire_bytes=wire[i], frames_802154=model[0], air_bytes=model[1],radio_energy_uj=model[2], blocks=blocks, calls_per_block=loops, iterations=blocks*loops, median_ms=statistics.median(medians), ci95_low_ms=lo, ci95_high_ms=hi, p95_ms=individual[math.ceil(.95*len(individual))-1]))
        for j,block in enumerate(batches,1):
            raw.append({'operation':name,'block':j,'durations_ns':' '.join(map(str,block))})
    write_csv('tlb_iot_benchmark_results.csv',rows);write_csv('tlb_iot_timing_samples.csv',raw)
    info=Path('/proc/cpuinfo').read_text() if Path('/proc/cpuinfo').exists() else ''
    fields=dict(line.split(':',1) for line in info.split('\n\n')[0].splitlines() if ':' in line)
    fields={k.strip():v.strip() for k,v in fields.items()}
    env=dict(cpu=fields.get('model name',platform.processor()),architecture=platform.machine(),os=platform.freedesktop_os_release().get('PRETTY_NAME') if hasattr(platform,'freedesktop_os_release') else platform.system(),kernel=platform.release(),python=platform.python_version(),implementation=platform.python_implementation(),cryptography=cryptography.__version__,openssl=backend.openssl_version_text(),ascon=version('ascon'),aead='pre-standard Ascon-128a; SP 800-232 conformance untested',affinity=affinity[:1],seed=seed,blocks=blocks,calls_per_block=loops,warmups_per_operation=warmup,interval_coverage=coverage,clock='perf_counter_ns',tamper='origin signature, certificate root, validator signature, Merkle sibling',all_seven_wire_lengths=True)
    (out/'benchmark_environment.json').write_text(json.dumps(env,indent=2)+'\n')
    print(json.dumps(env));print('Seven length assertions, upload round trips and all mutation checks passed.')
    for row in rows: print(row['wire_bytes'],round(row['median_ms'],5),round(row['ci95_low_ms'],5),round(row['ci95_high_ms'],5))
if __name__=='__main__':
    main()
