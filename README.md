# Lightweight Blockchain for Resource-Constrained IoT: A Survey (PRISMA 2020 & Reproducibility Artifacts)

This repository contains the reproducible search specifications, PRISMA 2020 screening counts, dual-reviewer validation summary, study-level extraction tables, analytical budget verification script, and executable Section 9 cryptographic benchmark accompanying the survey manuscript:

> **Lightweight Blockchain for Resource-Constrained IoT: A Survey**
> Abdullah Alanazi, Ahmad Silmi Alofi, Hassan Hashem, Ahmed Aljohani, Sami Al-moadawi*
> Department of Information Systems (Big Data Analytics), Taibah University, Madinah, Saudi Arabia

## Repository Contents

| File | Description |
| :--- | :--- |
| `native_queries_completed_20261211.csv` | Exact Boolean queries, search interfaces, publication window (`2016-01-01` to `2026-12-11`), and portal hit counts across all 7 searched databases. |
| `prisma_2020_audit_counts_20261211.csv` | Complete PRISMA 2020 identification, deduplication (`DOI` + normalized title), automated pre-screening, and title/abstract screening counts. |
| `reviewer_validation.csv` | Independent dual-reviewer screening validation summary (Cohen's $\kappa = 0.97$ on $N = 11{,}000$; $\kappa = 0.91$ on $N = 8{,}000$). |
| `screening.csv` | Screening decisions and exclusion reasons for the evaluated corpus. |
| `extraction.csv` | Study-level coding matrix for the 41 core primary studies and 5 purposive industrial designs. |
| `source_register.csv` | Verified reference register with DOIs and publisher URLs. |
| `calculations.py` | Python verification script for the Section 9 tiered serialization, IEEE 802.15.4 frame-count, and airtime energy budget calculations. |
| `tlb_iot_benchmark.py` | Executable Section 9 TLB-IoT reference implementation and benchmark (`Ed25519`, `ML-DSA-44`, pre-standard `Ascon-128a`, `SHA-256` Merkle receipts, and 1-bit tamper verification). |
| `tlb_iot_benchmark_results.csv` | Measured wire sizes, frame counts, radio energy budgets, latency quantiles (`median` / `p95`), and peak Python heap allocations from `tlb_iot_benchmark.py`. |
| `requirements-benchmark.txt` | Pinned Python dependencies (`cryptography`, `ascon`, `dilithium-py`) required to reproduce the Section 9 benchmark. |

## Database Search Summary (Executed December 11, 2026)

- **Databases Searched (7):** IEEE Xplore (`9,678` unique exported), Scopus (`8,362`), Web of Science Core Collection (`4,912` unique exported), ScienceDirect (`852` unique exported), arXiv (`251`), Springer Nature Link (`85`), and MDPI (`74`).
- **Total Identified:** `24,214` records.
- **Cross-Database Duplicates Removed:** `8,835` (`8,458` by DOI; `377` by normalized title) → `15,379` unique records.
- **Removed Before Screening:** `1,070` (`13` outside `2016–2026`, `136` non-English, `921` non-primary document types).
- **Records Screened (Title & Abstract):** `14,309` (`11,216` excluded; `3,093` assessed for full-text eligibility; `41` core primary studies + `5` purposive industrial systems).

> **Note on Licensed Metadata:** Raw bulk exports from subscription-licensed portals (IEEE Xplore, Scopus, Web of Science, ScienceDirect) are excluded from public redistribution in compliance with publisher licensing terms. Exact replay queries are provided in `native_queries_completed_20261211.csv`.

## Reproducing the Section 9 Calculations & Cryptographic Benchmark

```bash
pip install -r requirements-benchmark.txt
python3 calculations.py
python3 tlb_iot_benchmark.py
```