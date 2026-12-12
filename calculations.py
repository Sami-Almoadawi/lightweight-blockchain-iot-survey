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
    for m,i in [(273,18.8),(104,17.4),(120,17.4),(2460,17.4),(401,18.8),(593,18.8),(7260,18.8),(7469,18.8)]:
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
    annual = records('year_distribution.csv')
    assert sum(int(row['screened']) for row in annual) == 14309
    assert sum(int(row['coded_core']) for row in annual) == 41
    assert 10890 / 11000 == .99 and 7760 / 8000 == .97
    print("Search arithmetic, annual strata and raw agreements reconcile.")

    ipv6_datagram = 48 + 401
    reassembly_subtotal = 2 * 127 + ipv6_datagram
    with_pending = reassembly_subtotal + 32
    remaining = 10 * 1024 - with_pending
    assert (ipv6_datagram, reassembly_subtotal, with_pending, remaining) == (449, 703, 735, 9505)
    print("IPv6 datagram, two frame buffers plus datagram, pending digest subtotal, remaining SRAM:", ipv6_datagram, reassembly_subtotal, with_pending, remaining)
