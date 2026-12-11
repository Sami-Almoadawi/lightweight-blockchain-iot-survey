# Lightweight Blockchain for Resource-Constrained IoT: A Survey (PRISMA 2020 & Reproducibility Artifacts)

This repository contains the reproducible search specifications, PRISMA 2020 screening counts, study-level extraction tables, and analytical calculation scripts accompanying the survey manuscript:

> **Lightweight Blockchain for Resource-Constrained IoT: A Survey**

## Repository Contents

| File | Description |
| :--- | :--- |
| `native_queries_completed_20261211.csv` | Exact Boolean queries, search interfaces, publication window (`2016-01-01` to `2026-12-11`), and portal hit counts across all 7 searched databases. |
| `prisma_2020_audit_counts_20261211.csv` | Complete PRISMA 2020 identification, deduplication (`DOI` + normalized title), automated pre-screening, and title/abstract screening counts. |
| `screening.csv` | Screening decisions and exclusion reasons for the evaluated corpus. |
| `extraction.csv` | Study-level coding matrix for the 41 core primary studies and 5 purposive industrial designs. |
| `source_register.csv` | Verified reference register with DOIs and publisher URLs. |
| `calculations.py` | Python verification script for the Section 9 tiered serialization, frame-count, and airtime budget calculations (`104`-byte upload, `401`-byte verifiable receipt over IEEE 802.15.4). |

## Database Search Summary (Executed December 11, 2026)

- **Databases Searched (7):** IEEE Xplore (`9,678` unique exported), Scopus (`8,362`), Web of Science Core Collection (`4,912` unique exported), ScienceDirect (`852` unique exported), arXiv (`251`), Springer Nature Link (`85`), and MDPI (`74`).
- **Total Identified:** `24,214` records.
- **Cross-Database Duplicates Removed:** `8,835` (`8,458` by DOI; `377` by normalized title) &rarr; `15,379` unique records.
- **Removed Before Screening:** `1,070` (`13` outside `2016–2026`, `136` non-English, `921` non-primary document types).
- **Records Screened (Title & Abstract):** `14,309` (`11,216` excluded; `3,093` sought for full-text eligibility assessment; `41` core primary studies mapped in detail).

> **Note on Licensed Metadata:** Raw bulk exports from subscription-licensed portals (IEEE Xplore, Scopus, Web of Science, ScienceDirect) are excluded from public redistribution in compliance with publisher licensing terms. Exact replay queries are provided in `native_queries_completed_20261211.csv`.

## Reproducing the Analytical Calculations

```bash
python3 calculations.py
```
