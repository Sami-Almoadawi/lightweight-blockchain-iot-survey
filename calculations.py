"""Reproduce Section 9. Bytes, per-direction endpoint radio airtime; not measurements."""
from math import ceil
def packet(application):
    # One uncompressed IPv6/UDP datagram. DISPATCH byte is outside the IPv6 datagram.
    left=48+application
    if 1+left<=81:return [6+46+1+left]
    first=72  # floor((81-4-1)/8)*8
    frames=[6+46+4+1+first]
    left-=first
    while left>76:
        frames.append(6+46+5+72)
        left-=72
    return frames+[6+46+5+left]
def frame_sizes(message):
    # 960 bytes of content per application segment; 8-byte segment header only for large messages.
    chunks=[message] if message<=960 else [min(960,message-i)+8 for i in range(0,message,960)]
    return [f for c in chunks for f in packet(c)]
def cost(message,current):
    frames=frame_sizes(message)
    return len(frames),sum(frames),3*current/1000*8*sum(frames)/250000*1e6
if __name__=='__main__':
    for m,i in [(241,18.8),(273,18.8),(104,17.4),(120,17.4),(2460,17.4),(305,18.8),(337,18.8),(369,18.8),(401,18.8),(529,18.8),(593,18.8),(597,18.8),(604,18.8),(605,18.8),(7260,18.8),(7469,18.8)]:
        print(m,cost(m,i))
    import csv
    from pathlib import Path
    base = Path(__file__).resolve().parent
    def records(filename):
        with (base / filename).open(encoding="utf-8-sig") as handle:
            return list(csv.DictReader(handle))
    audit = [int(row["Count"]) for row in records("prisma_2020_audit_counts_20261211.csv")]
    assert sum(audit[:7]) == audit[7] == 24214
    assert sum(int(r['exported_unique_within_db']) for r in records('native_queries.csv')) == audit[7]
    assert 8458 + 377 == audit[8] and audit[7] - audit[8] == 15379
    assert sum(audit[8:12]) == 9905 and audit[7] - sum(audit[8:12]) == audit[12] == 14309
    assert sum(audit[13:18]) == audit[18] == 11216 and audit[12] - audit[18] == audit[19] == 3093
    assert audit[19] - 3052 == len(records('extraction.csv')) == 41
    dom_rows = records('domain_evidence.csv')
    assert len(dom_rows) == 38
    assert sum(1 for r in dom_rows if r['stratum'] == 'Core') == 33
    assert sum(1 for r in dom_rows if r['stratum'] != 'Core') == 5
    # Verify 127-entry reference register alignment (source_register.csv & reference_changes.csv)
    sr = records('source_register.csv')
    rc = records('reference_changes.csv')
    assert len(sr) == 127 and len(rc) == 127
    sr_map = {r['key']: int(r['final_reference']) for r in sr}
    rc_map = {r['key']: int(r['final_number']) for r in rc}
    assert sr_map == rc_map and sorted(sr_map.values()) == list(range(1, 128))
    assert (sr_map['ir'], sr_map['f204'], sr_map['In5'], sr_map['edm'], sr_map['Bu5']) == (7, 9, 41, 78, 80)
    aux_path = base / 'main.aux'
    if aux_path.exists():
        import re as _re
        aux_map = {k: int(v) for k, v in _re.findall(r'\\bibcite\{([^}]+)\}\{(\d+)\}', aux_path.read_text(encoding='utf-8'))}
        assert len(aux_map) == 127 and aux_map == sr_map
        print("Compiled main.aux matches all 127 keys in source_register.csv and reference_changes.csv.")
    annual = records('year_distribution.csv')
    assert sum(int(row['screened']) for row in annual) == 14309
    assert sum(int(row['coded_core']) for row in annual) == 41
    assert 10890 / 11000 == .99 and 7760 / 8000 == .97
    print("Search arithmetic, 127-entry reference registers, 38-row domain evidence, and raw agreements reconcile.")

    ipv6_datagram = 48 + 401
    reassembly_subtotal = 2 * 127 + ipv6_datagram
    with_pending = reassembly_subtotal + 32
    remaining = 10 * 1024 - with_pending
    assert (ipv6_datagram, reassembly_subtotal, with_pending, remaining) == (449, 703, 735, 9505)
    print("IPv6 datagram, two frame buffers plus datagram, narrow pending-digest subtotal, remaining SRAM:", ipv6_datagram, reassembly_subtotal, with_pending, remaining)

    # Singleton block receipt (m = 1, d = 0)
    assert cost(241, 18.8)[:2] == (4, 517)

    # Typical vs. ceiling 200-device pooled blocks (8 blocks of 17 leaves + 4 blocks of 16 leaves per minute)
    f17, air17, _ = cost(401, 18.8)
    f16, air16, _ = cost(369, 18.8)
    weighted_downlink_air = (8 * 17 * air17 + 4 * 16 * air16) / 200.0
    assert (f17, air17, f16, air16) == (7, 848, 6, 759)
    assert round(weighted_downlink_air, 2) == 819.52
    print(f"200-device pooled blocks: 17-leaf ceiling={air17} B, 16-leaf={air16} B, weighted mean={weighted_downlink_air:.2f} air B/reading.")

    # Separate per-tenant roots (4 equal tenants) + within-tenant even-spacing comparison
    f_t4, air_t4, _ = cost(305, 18.8)       # 4 tenant-local leaves (d=2) -> 305 B, 5 frames, 638 air B
    f_t200, air_t200, _ = cost(337, 18.8)   # 5 tenant-local leaves (d=3) -> 337 B, 6 frames, 727 air B
    f_t20k, air_t20k, _ = cost(529, 18.8)   # 417 tenant-local leaves (d=9) -> 529 B, 8 frames, 1,033 air B
    assert (f_t4, air_t4) == (5, 638)
    assert (f_t200, air_t200) == (6, 727)
    assert (f_t20k, air_t20k) == (8, 1033)
    tenant_weighted = (10 * 4 * air_t4 + 2 * 5 * air_t200) / 50.0
    assert round(tenant_weighted, 2) == 655.80
    upload_air = cost(104, 17.4)[1]
    rate_hz = 20000 / 60.0
    sep_per_reading = upload_air + air_t20k
    sep_chan_equiv = (rate_hz * sep_per_reading * 8) / 250000.0
    assert sep_per_reading == 1356 and round(sep_chan_equiv, 3) == 14.464 and ceil(sep_chan_equiv) == 15
    print(f"Separate 4-tenant roots: N=200 weighted={tenant_weighted:.2f} air B; N=20k -> 529 B ({f_t20k}f, {sep_chan_equiv:.3f} ch equiv).")

    # Two-level shared-root receipt size threshold (9-frame ceiling = 604 B; 597 B stays in 9 frames; 605 B -> 10 frames)
    assert cost(373, 18.8)[:2] == (6, 763) and cost(405, 18.8)[:2] == (7, 852)
    shared_small_weighted = (40 * 763 + 10 * 852) / 50.0
    assert round(shared_small_weighted, 2) == 780.80
    assert cost(597, 18.8)[:2] == (9, 1158)
    assert cost(604, 18.8)[:2] == (9, 1165)
    assert cost(605, 18.8)[:2] == (10, 1223)
    shared_20k_chan = (rate_hz * (upload_air + 1158) * 8) / 250000.0
    assert round(shared_20k_chan, 4) == 15.7973
    print(f"Shared-root 2-level receipt: N=200 weighted={shared_small_weighted:.2f} air B; N=20k 597 B (9f, 1,158 air B, {shared_20k_chan:.4f} ch equiv).")

    # Pooled aggregate radio capacity at N = 20,000 devices (1 reading/min, depth-11 classical receipt)
    receipt_d11_air = cost(593, 18.8)[1]
    per_reading_air = upload_air + receipt_d11_air
    agg_bps = rate_hz * per_reading_air * 8
    chan_equiv = agg_bps / 250000.0
    assert per_reading_air == 1477
    assert round(agg_bps / 1e6, 2) == 3.94
    assert round(chan_equiv, 2) == 15.75 and ceil(chan_equiv) == 16
    print(f"Pooled aggregate radio (20k devices): {per_reading_air} air B/reading, {agg_bps/1e6:.2f} Mbps, {chan_equiv:.2f} channels (min {ceil(chan_equiv)}).")

    # Packet-loss sensitivity P(complete) = (1 - p)^F without retransmission
    for p, exp_c, exp_pq in [(0.01, 93.21, 30.85), (0.02, 86.81, 9.41), (0.05, 69.83, 0.25), (0.10, 47.83, 0.00044)]:
        pc = ((1 - p) ** 7) * 100
        ppq = ((1 - p) ** 117) * 100
        assert round(pc, 2) == exp_c
        assert round(ppq, 5 if p == 0.10 else 2) == exp_pq
    print("Packet-loss sensitivity (7 vs 117 frames) reconciles.")