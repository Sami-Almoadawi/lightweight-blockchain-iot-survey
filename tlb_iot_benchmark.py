#!/usr/bin/env python3
"""TLB-IoT reference encoding and benchmark harness. See the reference specification.
Signatures share the native cryptography/OpenSSL backend. The legacy Ascon-128a
encoder is a Python implementation. Radio values are analytical airtime only.
Run in this directory with dependencies in requirements-benchmark.txt.
Pass --self-test to run all functional and Appendix A boundary tests without
overwriting the published Final-5 AMD EPYC 7763 timing CSV/JSON artifacts.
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
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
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
EMPTY_TENANT_PREFIX = b"\x03TLB-EMPTY-TENANT\x00"
SUPER_NODE_PREFIX = b"\x04TLB-SUPER\x00"

def hash_leaf(envelope: bytes) -> bytes:
    return hashlib.sha256(LEAF_PREFIX + envelope).digest()

def hash_node(left: bytes, right: bytes) -> bytes:
    return hashlib.sha256(NODE_PREFIX + left + right).digest()

def empty_tenant_root(tenant_id: int) -> bytes:
    """Deterministic placeholder root for an empty tenant (m_t = 0) in a 4-slot super-tree."""
    return hashlib.sha256(EMPTY_TENANT_PREFIX + struct.pack(">H", tenant_id)).digest()

def hash_super_node(left: bytes, right: bytes) -> bytes:
    return hashlib.sha256(SUPER_NODE_PREFIX + left + right).digest()

def build_super_tree(tenant_roots: list[bytes]) -> tuple[bytes, list[list[bytes]]]:
    """Fixed 4-tenant top tree (depth 2) over ordered tenant roots."""
    if len(tenant_roots) != 4:
        raise ValueError("Building super-tree requires exactly 4 ordered tenant roots")
    lvl1 = [hash_super_node(tenant_roots[0], tenant_roots[1]), hash_super_node(tenant_roots[2], tenant_roots[3])]
    root = hash_super_node(lvl1[0], lvl1[1])
    return root, [tenant_roots, lvl1, [root]]

def super_proof(super_levels: list[list[bytes]], tenant_slot: int) -> list[bytes]:
    if not (0 <= tenant_slot < 4):
        raise ValueError("tenant_slot must be in 0..3")
    sib0 = super_levels[0][tenant_slot ^ 1]
    sib1 = super_levels[1][(tenant_slot // 2) ^ 1]
    return [sib0, sib1]

def merkle_depth(leaf_count: int) -> int:
    """Return d = ceil(log2(m)) for m >= 1 (m=1 -> d=0). Reject empty blocks (m <= 0)."""
    if leaf_count < 1:
        raise ValueError("Empty block (m < 1) cannot produce an inclusion tree")
    return math.ceil(math.log2(leaf_count))

def build_merkle_tree(leaves: list[bytes]) -> tuple[bytes, list[list[bytes]]]:
    m = len(leaves)
    depth = merkle_depth(m)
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
SHARED_CERT_DOMAIN = b"TLB-SHARED-CERT-v1|"
HANDOVER_DOMAIN = b"TLB-HANDOVER-v1|"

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
    sign_input = CONTEXT_AD + header + (nonce if explicit_nonce else b"") + ct_and_tag
    sig = sk.sign(sign_input)
    assert len(sig) == 64
    if explicit_nonce:
        return header + nonce + ct_and_tag + sig  # 8 + 16 + 32 + 64 = 120 B
    return header + ct_and_tag + sig              # 8 + 32 + 64 = 104 B

def verify_upload_ed25519(
    obj: bytes,
    aead_key: bytes,
    pk,
    tenant_id: int,
    epoch: int,
    explicit_nonce: bool = False,
) -> bytes | None:
    """Verify origin signature, canonical nonce binding, and AEAD tag; return plaintext or None."""
    expected_len = 120 if explicit_nonce else 104
    if len(obj) != expected_len:
        return None
    shift = 16 if explicit_nonce else 0
    header = obj[:8]
    wire_nonce = obj[8:24] if explicit_nonce else b""
    ct_and_tag = obj[8 + shift : -64]
    sig = obj[-64:]
    sign_input = CONTEXT_AD + header + wire_nonce + ct_and_tag
    try:
        pk.verify(sig, sign_input)
    except InvalidSignature:
        return None
    device_id, seq = struct.unpack(">II", header)
    canonical_nonce = struct.pack(">IIII", tenant_id, device_id, epoch, seq)
    if explicit_nonce and wire_nonce != canonical_nonce:
        return None
    return ascon.decrypt(aead_key, canonical_nonce, CONTEXT_AD, ct_and_tag, variant="Ascon-128a")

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

def encode_shared_root_receipt(
    epoch: int,
    height: int,
    super_root: bytes,
    signer_bitmap: int,
    tenant_slot: int,
    total_leaf_count: int,
    tenant_leaf_index: int,
    tenant_leaf_count: int,
    signatures: list[bytes],
    local_siblings: list[bytes],
    top_siblings: list[bytes],
) -> bytes:
    """Two-level shared-root receipt: 53 B header (49 B base + 2 B tenant_slot + 2 B tenant_leaf_count)
    + q*64 B validator signatures + d_local*32 B local siblings + 2*32 B super-tree siblings.
    At d_local=9 (N=20,000, 417 leaves/tenant), total = 53 + 192 + 288 + 64 = 597 B (<= 604 B -> 9 frames).
    """
    hdr = struct.pack(
        ">IQ32sBHHHH",
        epoch,
        height,
        super_root,
        signer_bitmap,
        tenant_leaf_index,
        total_leaf_count,
        tenant_slot,
        tenant_leaf_count,
    )
    assert len(hdr) == 53 and len(top_siblings) == 2
    return hdr + b"".join(signatures) + b"".join(local_siblings) + b"".join(top_siblings)

def verify_shared_root_receipt_ed25519(
    receipt: bytes,
    envelope: bytes,
    validator_pks: list,
    quorum_q: int,
) -> bool:
    if len(receipt) < 53:
        return False
    epoch, height, super_root, bitmap, t_idx, total_cnt, t_slot, t_cnt = struct.unpack(">IQ32sBHHHH", receipt[:53])
    if t_cnt < 1 or not (0 <= t_idx < t_cnt <= total_cnt and 0 <= t_slot < 4 and 1 <= quorum_q <= len(validator_pks)):
        return False
    if bitmap >> len(validator_pks):
        return False
    d_local = merkle_depth(t_cnt)
    sig_end = 53 + quorum_q * 64
    sib_bytes = receipt[sig_end:]
    if len(sib_bytes) != (d_local + 2) * 32:
        return False
    sigs = [receipt[53 + i * 64 : 53 + (i + 1) * 64] for i in range(quorum_q)]
    local_sibs = [sib_bytes[i * 32 : (i + 1) * 32] for i in range(d_local)]
    top_sibs = [sib_bytes[(d_local + i) * 32 : (d_local + i + 1) * 32] for i in range(2)]

    # 1. Reconstruct tenant-local root
    cur = hash_leaf(envelope)
    idx = t_idx
    for sib in local_sibs:
        cur = hash_node(cur, sib) if idx % 2 == 0 else hash_node(sib, cur)
        idx //= 2
    # 2. Ascend 2-level building super-tree
    s_idx = t_slot
    for sib in top_sibs:
        cur = hash_super_node(cur, sib) if s_idx % 2 == 0 else hash_super_node(sib, cur)
        s_idx //= 2
    if cur != super_root:
        return False

    # 3. Verify quorum certificate over (epoch, height, total_cnt, super_root)
    cert_msg = SHARED_CERT_DOMAIN + struct.pack(">IQH32s", epoch, height, total_cnt, super_root)
    signer_indices = [i for i in range(len(validator_pks)) if (bitmap >> i) & 1]
    if len(signer_indices) != quorum_q:
        return False
    try:
        for pk_i, sig in zip(signer_indices, sigs):
            validator_pks[pk_i].verify(sig, cert_msg)
    except InvalidSignature:
        return False
    return True

def verify_receipt_ed25519(
    receipt: bytes,
    envelope: bytes,
    validator_pks: list,
    quorum_q: int,
) -> bool:
    if len(receipt) < 49:
        return False
    epoch, height, root, bitmap, leaf_idx, leaf_cnt = struct.unpack(">IQ32sBHH", receipt[:49])
    if leaf_cnt < 1 or not (0 <= leaf_idx < leaf_cnt and 1 <= quorum_q <= len(validator_pks)) or bitmap >> len(validator_pks):
        return False
    depth = merkle_depth(leaf_cnt)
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
    if leaf_cnt < 1 or not (0 <= leaf_idx < leaf_cnt and 1 <= quorum_q <= len(validator_pks)) or bitmap >> len(validator_pks):
        return False
    depth = merkle_depth(leaf_cnt)
    sig_len = 2420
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

class StatefulReceiptVerifier:
    """Monotonic epoch/height/root guard enforcing Appendix A freshness and dual-quorum handover.
    Initial trusted validator keys must be installed via an external authenticated bootstrap precondition.
    Receipts from future epochs are rejected until authorize_epoch_transition verifies a handover
    signed by both the current and incoming quorums.
    """
    def __init__(self, trusted_epoch: int, validator_pks: list, quorum_q: int, trusted_height: int = 0, accepted_root: bytes | None = None):
        self.trusted_epoch = trusted_epoch
        self.validator_pks = list(validator_pks)
        self.quorum_q = quorum_q
        self.trusted_height = trusted_height
        self.accepted_root_at_height = accepted_root

    def export_checkpoint(self) -> dict:
        return {
            "epoch": self.trusted_epoch,
            "height": self.trusted_height,
            "root": self.accepted_root_at_height.hex() if self.accepted_root_at_height else None,
            "quorum_q": self.quorum_q,
        }

    @classmethod
    def from_checkpoint(cls, cp: dict, validator_pks: list) -> "StatefulReceiptVerifier":
        root = bytes.fromhex(cp["root"]) if cp["root"] is not None else None
        return cls(cp["epoch"], validator_pks, cp["quorum_q"], cp["height"], root)

    def authorize_epoch_transition(
        self,
        new_epoch: int,
        activation_height: int,
        new_validator_pks: list,
        new_quorum_q: int,
        old_bitmap: int,
        old_sigs: list[bytes],
        new_bitmap: int,
        new_sigs: list[bytes],
    ) -> bool:
        if new_epoch != self.trusted_epoch + 1 or activation_height < self.trusted_height:
            return False
        if not (1 <= new_quorum_q <= len(new_validator_pks)):
            return False
        new_keys_digest = hashlib.sha256(b"".join(pk.public_bytes(Encoding.Raw, PublicFormat.Raw) for pk in new_validator_pks)).digest()
        last_root = self.accepted_root_at_height or (b"\x00" * 32)
        handover_msg = HANDOVER_DOMAIN + struct.pack(">IIQ32s32s", self.trusted_epoch, new_epoch, activation_height, last_root, new_keys_digest)
        old_idx = [i for i in range(len(self.validator_pks)) if (old_bitmap >> i) & 1]
        new_idx = [i for i in range(len(new_validator_pks)) if (new_bitmap >> i) & 1]
        if len(old_idx) != self.quorum_q or len(new_idx) != new_quorum_q:
            return False
        try:
            for i, sig in zip(old_idx, old_sigs):
                self.validator_pks[i].verify(sig, handover_msg)
            for i, sig in zip(new_idx, new_sigs):
                new_validator_pks[i].verify(sig, handover_msg)
        except InvalidSignature:
            return False
        self.trusted_epoch = new_epoch
        self.trusted_height = activation_height
        self.accepted_root_at_height = None
        self.validator_pks = list(new_validator_pks)
        self.quorum_q = new_quorum_q
        return True

    def verify_ed25519(self, receipt: bytes, envelope: bytes) -> bool:
        if len(receipt) < 49:
            return False
        epoch, height, root, _, _, _ = struct.unpack(">IQ32sBHH", receipt[:49])
        # Reject stale AND unauthorized future epochs (epoch must match installed trusted_epoch)
        if epoch != self.trusted_epoch:
            return False
        if height < self.trusted_height:
            return False
        if height == self.trusted_height and self.accepted_root_at_height is not None and root != self.accepted_root_at_height:
            return False
        if not verify_receipt_ed25519(receipt, envelope, self.validator_pks, self.quorum_q):
            return False
        if height > self.trusted_height:
            self.trusted_height = height
            self.accepted_root_at_height = root
        elif self.accepted_root_at_height is None:
            self.accepted_root_at_height = root
        return True

def binomial_interval(values):
    """Distribution-free interval for the median of the block medians."""
    ordered = sorted(values)
    n = len(ordered)
    good = [i for i in range(n // 2) if 2 * sum(math.comb(n, j) for j in range(i + 1)) / 2**n <= .05]
    k = max(good, default=-1) + 1
    coverage = 1 - 2 * sum(math.comb(n, j) for j in range(k)) / 2**n
    return ordered[k], ordered[-k-1], coverage

def run_boundary_tests(symmetric_key, device, pq_device, keys, pq_keys, pub, pq_pub, payload, u0, u1, uq):
    """Verify Appendix A boundary cases: m=0 rejection, m=1 singleton (d=0),
    non-power-of-two last-leaf proof, explicit-nonce tamper rejection, full ML-DSA
    origin-to-receipt vector, two-level shared-root receipt (with empty tenant),
    and stateful guard checks (stale epoch, unauthorized future epoch, conflicting
    same-height root, restart restoration, and authorized dual-quorum handover).
    """
    # 1. Empty block (m = 0) rejected
    try:
        build_merkle_tree([])
    except ValueError:
        pass
    else:
        raise AssertionError("Empty block (m=0) accepted by build_merkle_tree")
    empty_rcpt = encode_receipt(1, 4200, b"\x00" * 32, 0b111, 0, 0, [b"\x00" * 64] * 3, [])
    assert not verify_receipt_ed25519(empty_rcpt, u0, pub, 3)

    # 2. Singleton block (m = 1 -> d = 0, 241 B receipt)
    s_root, s_tree = build_merkle_tree([u0])
    s_proof = merkle_proof(s_tree, 0)
    assert len(s_proof) == 0 and s_root == hash_leaf(u0)
    s_cert = CERT_DOMAIN + struct.pack(">IQH32s", 1, 4201, 1, s_root)
    s_sigs = [s.sign(s_cert) for s in keys[:3]]
    s_rcpt = encode_receipt(1, 4201, s_root, 0b111, 0, 1, s_sigs, s_proof)
    assert len(s_rcpt) == 241
    assert verify_receipt_ed25519(s_rcpt, u0, pub, 3)
    assert not verify_receipt_ed25519(s_rcpt, u1, pub, 3)
    assert not verify_receipt_ed25519(s_rcpt + b"\x00" * 32, u0, pub, 3)

    # 3. Last-leaf proof with non-power-of-two padding (m = 17, leaf_index = 16)
    leaves_17 = [os.urandom(104) for _ in range(16)] + [u0]
    root17, tree17 = build_merkle_tree(leaves_17)
    proof_last = merkle_proof(tree17, 16)
    assert len(proof_last) == 5
    cert17 = CERT_DOMAIN + struct.pack(">IQH32s", 1, 4202, 17, root17)
    sigs17 = [s.sign(cert17) for s in keys[:3]]
    rcpt_last = encode_receipt(1, 4202, root17, 0b111, 16, 17, sigs17, proof_last)
    assert len(rcpt_last) == 401
    assert verify_receipt_ed25519(rcpt_last, u0, pub, 3)
    bad_idx_rcpt = encode_receipt(1, 4202, root17, 0b111, 17, 17, sigs17, proof_last)
    assert not verify_receipt_ed25519(bad_idx_rcpt, u0, pub, 3)

    # 4. Explicit-nonce tamper rejected at origin signature verification
    assert verify_upload_ed25519(u1, symmetric_key, device.public_key(), 1, 1, explicit_nonce=True) == payload
    tampered_nonce = bytearray(u1)
    tampered_nonce[8] ^= 1
    assert verify_upload_ed25519(bytes(tampered_nonce), symmetric_key, device.public_key(), 1, 1, explicit_nonce=True) is None

    # 5. Full ML-DSA-44 origin-to-receipt vector (uq inserted directly as leaf)
    pq_leaves = [os.urandom(104) for _ in range(16)] + [uq]
    pq_root, pq_tree = build_merkle_tree(pq_leaves)
    pq_cert = CERT_DOMAIN + struct.pack(">IQH32s", 1, 4203, 17, pq_root)
    pq_sigs = [s.sign(pq_cert) for s in pq_keys[:3]]
    pq_rcpt = encode_receipt(1, 4203, pq_root, 0b111, 16, 17, pq_sigs, merkle_proof(pq_tree, 16))
    assert len(uq) == 2460 and len(pq_rcpt) == 7469
    assert verify_receipt_mldsa44(pq_rcpt, uq, pq_pub, 3)
    pq_tampered = bytearray(pq_rcpt)
    pq_tampered[-1] ^= 1
    assert not verify_receipt_mldsa44(bytes(pq_tampered), uq, pq_pub, 3)

    # 6. Two-level shared-root receipt (including an empty tenant slot 3; N=20k d_local=9 -> 597 B <= 604 B -> 9 frames)
    t0_leaves = [u0] + [os.urandom(104) for _ in range(416)]  # 417 leaves -> d_local = 9
    t0_root, t0_tree = build_merkle_tree(t0_leaves)
    t1_root, _ = build_merkle_tree([os.urandom(104) for _ in range(5)])
    t2_root, _ = build_merkle_tree([os.urandom(104) for _ in range(4)])
    t3_root = empty_tenant_root(3)  # empty tenant placeholder
    sup_root, sup_levels = build_super_tree([t0_root, t1_root, t2_root, t3_root])
    total_cnt = 417 + 5 + 4 + 0
    sup_cert = SHARED_CERT_DOMAIN + struct.pack(">IQH32s", 1, 4204, total_cnt, sup_root)
    sup_sigs = [s.sign(sup_cert) for s in keys[:3]]
    shared_rcpt = encode_shared_root_receipt(
        1, 4204, sup_root, 0b111, 0, total_cnt, 0, 417, sup_sigs, merkle_proof(t0_tree, 0), super_proof(sup_levels, 0)
    )
    assert len(shared_rcpt) == 597 and radio_cost(len(shared_rcpt), 18.8)[0] == 9
    assert verify_shared_root_receipt_ed25519(shared_rcpt, u0, pub, 3)
    # Wrong tenant slot fails
    bad_slot_rcpt = encode_shared_root_receipt(
        1, 4204, sup_root, 0b111, 1, total_cnt, 0, 417, sup_sigs, merkle_proof(t0_tree, 0), super_proof(sup_levels, 0)
    )
    assert not verify_shared_root_receipt_ed25519(bad_slot_rcpt, u0, pub, 3)

    # 7. Stateful guard: stale epoch, unauthorized future epoch, conflicting same-height root, restart restore, authorized handover
    guard = StatefulReceiptVerifier(trusted_epoch=1, validator_pks=pub, quorum_q=3, trusted_height=4200)
    assert guard.verify_ed25519(s_rcpt, u0)  # epoch 1, height 4201 accepted

    # 7a. Stale epoch 0 rejected
    stale_cert = CERT_DOMAIN + struct.pack(">IQH32s", 0, 4205, 1, s_root)
    stale_rcpt = encode_receipt(0, 4205, s_root, 0b111, 0, 1, [s.sign(stale_cert) for s in keys[:3]], [])
    assert not guard.verify_ed25519(stale_rcpt, u0)

    # 7b. Unauthorized future epoch 2 rejected before handover
    fut_cert = CERT_DOMAIN + struct.pack(">IQH32s", 2, 4205, 1, s_root)
    fut_rcpt = encode_receipt(2, 4205, s_root, 0b111, 0, 1, [s.sign(fut_cert) for s in keys[:3]], [])
    assert verify_receipt_ed25519(fut_rcpt, u0, pub, 3)  # statelessly valid under old keys
    assert not guard.verify_ed25519(fut_rcpt, u0)       # stateful guard rejects unauthorized future epoch

    # 7c. Conflicting same-height root (epoch 1, height 4201, different root) rejected
    alt_root, _ = build_merkle_tree([u1])
    alt_cert = CERT_DOMAIN + struct.pack(">IQH32s", 1, 4201, 1, alt_root)
    alt_rcpt = encode_receipt(1, 4201, alt_root, 0b111, 0, 1, [s.sign(alt_cert) for s in keys[:3]], [])
    assert verify_receipt_ed25519(alt_rcpt, u1, pub, 3)
    assert not guard.verify_ed25519(alt_rcpt, u1)

    # 7d. Restart restoration preserves monotonic height & rejects lower height 4200
    saved_cp = guard.export_checkpoint()
    restored = StatefulReceiptVerifier.from_checkpoint(saved_cp, pub)
    old_h_cert = CERT_DOMAIN + struct.pack(">IQH32s", 1, 4200, 1, s_root)
    old_h_rcpt = encode_receipt(1, 4200, s_root, 0b111, 0, 1, [s.sign(old_h_cert) for s in keys[:3]], [])
    assert not restored.verify_ed25519(old_h_rcpt, u0)

    # 7e. Authorized dual-quorum epoch transition to epoch 2 with fresh validator set
    new_keys = [Ed25519PrivateKey.generate() for _ in range(4)]
    new_pub = [sk.public_key() for sk in new_keys]
    new_keys_digest = hashlib.sha256(b"".join(pk.public_bytes(Encoding.Raw, PublicFormat.Raw) for pk in new_pub)).digest()
    h_msg = HANDOVER_DOMAIN + struct.pack(">IIQ32s32s", 1, 2, 4205, s_root, new_keys_digest)
    old_h_sigs = [s.sign(h_msg) for s in keys[:3]]
    new_h_sigs = [s.sign(h_msg) for s in new_keys[:3]]
    assert restored.authorize_epoch_transition(2, 4205, new_pub, 3, 0b111, old_h_sigs, 0b111, new_h_sigs)
    ep2_cert = CERT_DOMAIN + struct.pack(">IQH32s", 2, 4206, 1, s_root)
    ep2_rcpt = encode_receipt(2, 4206, s_root, 0b111, 0, 1, [s.sign(ep2_cert) for s in new_keys[:3]], [])
    assert restored.verify_ed25519(ep2_rcpt, u0)
    assert not restored.verify_ed25519(s_rcpt, u0)  # old epoch 1 now rejected

def fixtures():
    symmetric_key = os.urandom(16)
    device = Ed25519PrivateKey.generate()
    pq_device = MLDSA44PrivateKey.generate()
    keys = [Ed25519PrivateKey.generate() for _ in range(4)]
    pq_keys = [MLDSA44PrivateKey.generate() for _ in range(4)]
    pub, pq_pub = [[sk.public_key() for sk in group] for group in (keys, pq_keys)]
    payload = struct.pack('>Qd', 1797000000, 23.45)
    sequence = count(1)
    def upload(explicit=False, pq=False):
        seq = next(sequence)
        if pq:
            return encode_upload_mldsa44(symmetric_key, pq_device, 1, 17, 1, seq, payload)
        return encode_upload_ed25519(symmetric_key, device, 1, 17, 1, seq, payload, explicit)
    u0, u1, uq = upload(), upload(True), upload(pq=True)
    for obj, key, size, shift in [(u0, device.public_key(), 64, 0), (u1, device.public_key(), 64, 16), (uq, pq_device.public_key(), 2420, 0)]:
        header, wire_nonce, ct, signature = obj[:8], (obj[8:24] if shift else b""), obj[8 + shift : -size], obj[-size:]
        msg = CONTEXT_AD + header + wire_nonce + ct
        key.verify(signature, msg)
        try:
            key.verify(bytes([signature[0] ^ 1]) + signature[1:], msg)
        except InvalidSignature:
            pass
        else:
            raise AssertionError('Corrupted origin signature accepted')
        device_id, seq = struct.unpack('>II', header)
        nonce = struct.pack('>IIII', 1, device_id, 1, seq)
        if shift:
            assert wire_nonce == nonce
        assert ascon.decrypt(symmetric_key, nonce, CONTEXT_AD, ct, variant='Ascon-128a') == payload
    def receipt(n, signers):
        root, tree = build_merkle_tree([u0] + [os.urandom(104) for _ in range(n - 1)])
        cert = CERT_DOMAIN + struct.pack('>IQH32s', 1, 4200, n, root)
        sigs = [s.sign(cert) for s in signers]
        return encode_receipt(1, 4200, root, 2**len(sigs) - 1, 0, n, sigs, merkle_proof(tree, 0))
    objs = [receipt(17, keys[:1]), receipt(17, keys[:3]), receipt(1667, keys[:3]), receipt(17, pq_keys[:3])]
    def check(i, obj):
        if i == 3:
            return verify_receipt_mldsa44(obj, u0, pq_pub, 3)
        return verify_receipt_ed25519(obj, u0, pub, 1 if i == 0 else 3)
    for i, obj in enumerate(objs):
        assert check(i, obj)
        for j in (12, 49, len(obj) - 1):
            altered = bytearray(obj); altered[j] ^= 1
            assert not check(i, bytes(altered))
    wire = [u0, u1, objs[0], objs[1], objs[2], uq, objs[3]]
    assert list(map(len, wire)) == [104, 120, 273, 401, 593, 2460, 7469]
    run_boundary_tests(symmetric_key, device, pq_device, keys, pq_keys, pub, pq_pub, payload, u0, u1, uq)
    return [upload, lambda: upload(True), lambda: check(0, objs[0]), lambda: check(1, objs[1]), lambda: check(2, objs[2]), lambda: upload(pq=True), lambda: check(3, objs[3])]

def main():
    if '--self-test' in sys.argv:
        fixtures()
        print('All 7 wire-length assertions, shared-root (597 B, empty tenant), and stateful handover/freshness tests passed.')
        return
    out = Path(os.environ.get('TLB_OUT', '.')); out.mkdir(exist_ok=True, parents=True)
    loops, blocks, warmup = 25, 41, 25
    seed = 20261212
    names = ['Ascon-128a + Ed25519 upload, derived nonce', 'Ascon-128a + Ed25519 upload, explicit nonce', 'Signed-log receipt, depth 5', 'Ed25519 quorum receipt, depth 5', 'Ed25519 quorum receipt, depth 11', 'Ascon-128a + ML-DSA-44 upload', 'ML-DSA-44 quorum receipt, depth 5']
    wire = [104, 120, 273, 401, 593, 2460, 7469]
    ops = fixtures()
    affinity = sorted(os.sched_getaffinity(0)) if hasattr(os, 'sched_getaffinity') else []
    if affinity: os.sched_setaffinity(0, {affinity[0]})
    for op in ops:
        for _ in range(warmup): op()
    rng = random.Random(seed); rounds = list(range(len(ops))); samples = [[] for op in ops]
    for b in range(blocks):
        rng.shuffle(rounds)
        for i in rounds:
            times = []
            for _ in range(loops):
                t0 = time.perf_counter_ns(); result = ops[i](); elapsed = time.perf_counter_ns() - t0
                assert result
                times.append(elapsed)
            samples[i].append(times)
    def write_csv(name, rows):
        with (out / name).open('w', newline='', encoding='utf-8') as f:
            writer = csv.DictWriter(f, fieldnames=list(rows[0])); writer.writeheader(); writer.writerows(rows)
    rows = []; raw = []
    for i, name in enumerate(names):
        batches = samples[i]
        medians = [statistics.median(lst) / 1e6 for lst in batches]
        lo, hi, coverage = binomial_interval(medians)
        individual = sorted(v / 1e6 for block in batches for v in block)
        model = radio_cost(wire[i], 17.4 if i in (0, 1, 5) else 18.8)
        rows.append(dict(operation=name, wire_bytes=wire[i], frames_802154=model[0], air_bytes=model[1], radio_energy_uj=model[2], blocks=blocks, calls_per_block=loops, iterations=blocks * loops, median_ms=statistics.median(medians), ci95_low_ms=lo, ci95_high_ms=hi, p95_ms=individual[math.ceil(.95 * len(individual)) - 1]))
        for j, block in enumerate(batches, 1):
            raw.append({'operation': name, 'block': j, 'durations_ns': ' '.join(map(str, block))})
    write_csv('tlb_iot_benchmark_results.csv', rows); write_csv('tlb_iot_timing_samples.csv', raw)
    info = Path('/proc/cpuinfo').read_text() if Path('/proc/cpuinfo').exists() else ''
    fields = dict(line.split(':', 1) for line in info.split('\n\n')[0].splitlines() if ':' in line)
    fields = {k.strip(): v.strip() for k, v in fields.items()}
    env = dict(cpu=fields.get('model name', platform.processor()), architecture=platform.machine(), os=platform.freedesktop_os_release().get('PRETTY_NAME') if hasattr(platform, 'freedesktop_os_release') else platform.system(), kernel=platform.release(), python=platform.python_version(), implementation=platform.python_implementation(), cryptography=cryptography.__version__, openssl=backend.openssl_version_text(), ascon=version('ascon'), aead='pre-standard Ascon-128a; SP 800-232 conformance untested', affinity=affinity[:1], seed=seed, blocks=blocks, calls_per_block=loops, warmups_per_operation=warmup, interval_coverage=coverage, clock='perf_counter_ns', tamper='origin signature, explicit nonce, certificate root, validator signature, Merkle sibling, shared-root tenant slot, stale/future epoch, conflicting root, handover', all_seven_wire_lengths=True)
    (out / 'benchmark_environment.json').write_text(json.dumps(env, indent=2) + '\n')
    print(json.dumps(env)); print('Seven length assertions, shared-root, handover, and all mutation checks passed.')
    for row in rows: print(row['wire_bytes'], round(row['median_ms'], 5), round(row['ci95_low_ms'], 5), round(row['ci95_high_ms'], 5))

if __name__ == '__main__':
    main()
