# Lightweight Blockchain for Resource-Constrained IoT: A Survey of Endpoint Verification, Trust Assumptions, and Post-Quantum Resource Costs

**Authors:** Abdullah Alanazi, Ahmad Silmi Alofi, Hassan Hashem, Ahmed Aljohani, and [Sami Al-moadawi](https://orcid.org/0009-0001-9039-663X)  
**Affiliation:** Department of Information Systems (Big Data Analytics), Taibah University, Madinah, Saudi Arabia  
**Repository:** https://github.com/Sami-Almoadawi/lightweight-blockchain-iot-survey

---

## Overview

This repository provides the complete reproducible artifacts, PRISMA 2020 search and screening records, primary-study extraction registers, vector figures, LaTeX manuscript sources, and the **TLB-IoT** reference encoding and host-benchmark harness accompanying our systematic survey *Lightweight Blockchain for Resource-Constrained IoT: A Survey of Endpoint Verification, Trust Assumptions, and Post-Quantum Resource Costs*.

### Systematic Review Summary (PRISMA 2020)

| Stage | Count | Notes |
| --- | ---: | --- |
| Records identified (7 databases, 2016–2026) | 24,214 | IEEE Xplore, Scopus, Web of Science, ScienceDirect, arXiv, Springer, MDPI |
| Records removed before screening | 9,905 | 8,835 duplicates (8,458 DOI + 377 title), 13 date, 136 non-English, 921 ineligible type |
| Records screened (title/abstract) | 14,309 | Independent validation: κ = 0.97 (*N* = 11,000); κ = 0.91 (*N* = 8,000) |
| Full-text reports assessed | 3,093 | 0 unretrieved; 3,052 excluded at full text |
| **Core primary studies synthesized** | **41** | Plus 5 purposive industrial exemplars (Tables 16–20 map 30 domain rows [25 core + 5 industrial] and Table 21 maps 8 core Mobility studies = 38 rows total in `domain_evidence.csv`) |

### TLB-IoT Worked Budget & Host Timing Highlights

Host measurements were executed on one logical CPU of an **AMD EPYC 7763** (Debian GNU/Linux 13, CPython 3.12.16, `cryptography 50.0.0` / **OpenSSL 4.0.1**, `ascon 0.0.9`), across 41 randomized blocks of 25 calls after 25 warm-up calls. Radio airtime energy models secured IEEE 802.15.4 / RFC 4944 framing (CC2420 typical currents, 3 V, 250 kb/s).

| Operation | App Bytes | Secured Frames | Air Bytes | Radio Energy (µJ) | Host Median (95% CI), ms |
| --- | ---: | ---: | ---: | ---: | --- |
| Ascon-128a + Ed25519 upload (implicit nonce) | 104 | 3 | 323 | 539.5 | 0.331 (0.324–0.336) |
| Ascon-128a + ML-DSA-44 upload | 2,460 | 39 | 4,851 | 8,103.1 | 0.939 (0.920–0.953) |
| Central signed log receipt (17 leaves, *d* = 5) | 273 | 5 | 606 | 1,093.7 | 0.125 (0.124–0.127) |
| Classical Ed25519 quorum receipt (17 leaves, *d* = 5) | 401 | 7 | 848 | 1,530.5 | 0.380 (0.377–0.386) |
| Post-quantum ML-DSA-44 quorum receipt (17 leaves, *d* = 5) | 7,469 | 117 | 14,586 | 26,324.8 | 0.419 (0.414–0.428) |

---

## Repository Structure

- **PRISMA & Literature Registers:** `executed_queries.csv`, `native_queries.csv`, `native_queries_completed_20261211.csv`, `prisma_2020_audit_counts_20261211.csv`, `screening.csv`, `reviewer_validation.csv`, `year_distribution.csv`, `extraction.csv`, `domain_evidence.csv`, `industrial_discovery.csv`, `protocol_matrix.csv`, `source_register.csv`, `reference_changes.csv`, `reference_lookup_log.csv`
- **Benchmark Harness & Analytical Verification:** `tlb_iot_benchmark.py`, `tlb_iot_benchmark_results.csv`, `tlb_iot_timing_samples.csv`, `benchmark_environment.json`, `requirements-benchmark.txt`, `calculations.py`, `figure_math.py`
- **Vector Figures:** `generate_figures.py`, `figures/` (TikZ `.tex` and vector `.svg` masters for Figs. 1–7)
- **Manuscript Sources:** `main.tex`, `references.bib`, `references.tex`, `glossary_defs.tex`, and modular section/appendix `.tex` files (11 sections, 3 appendices, 7 figures, 22 tables, 127 references)
- **Detailed Reproduction Notes:** [`Verification_and_reproduction.md`](Verification_and_reproduction.md)

---

## Quick Reproduction

### 1. Verify PRISMA arithmetic, wire budgets, and SRAM accounting
```bash
python3 calculations.py
```

### 2. Re-run the TLB-IoT host benchmark harness
```bash
python3 -m pip install -r requirements-benchmark.txt
TLB_OUT=repeat python3 tlb_iot_benchmark.py
```

### 3. Regenerate analytical figures (SVG + TikZ)
```bash
python3 generate_figures.py
```

### 4. Compile the LaTeX manuscript
```bash
pdflatex main.tex
pdflatex main.tex
pdflatex main.tex
```

---

## Citation

If you use this survey, extraction register, or benchmark harness, please cite:

```bibtex
@article{alanazi2026lightweight,
  title   = {Lightweight Blockchain for Resource-Constrained IoT: A Survey of Endpoint Verification, Trust Assumptions, and Post-Quantum Resource Costs},
  author  = {Alanazi, Abdullah and Alofi, Ahmad Silmi and Hashem, Hassan and Aljohani, Ahmed and Al-moadawi, Sami},
  year    = {2026},
  note    = {Department of Information Systems (Big Data Analytics), Taibah University, Madinah, Saudi Arabia},
  url     = {https://github.com/Sami-Almoadawi/lightweight-blockchain-iot-survey}
}
```

## License

Code and scripts are released under the **MIT License**; datasets, extraction registers, and figures are released under **CC-BY-4.0**. See [`LICENSE`](LICENSE) for details.

## Release Verification (Final-8)

- **Drop-In Sync Package Note:** `GitHub_Sync_Final-8.zip` is an overlay containing the 16 updated scripts, registers, vector SVGs, documentation, and `SHA256SUMS.txt` (with no `.tex` sources) designed to be extracted directly over the base repository; the complete modular LaTeX manuscript sources are distributed in `Blockchain_IoT_Q1_Overleaf_Final-8.zip`.
- Run `python3 calculations.py` to verify all PRISMA counts, 38-row `domain_evidence.csv`, direct 127/127 bibliography alignment (including `main.aux` when present), typical vs. ceiling block averages (`819.52` vs. `848` on-air B), separate 4-tenant root budgets (`337 B` / `529 B` / `14.464` ch equiv), two-level shared-root budgets (`780.80` on-air B = `4.72%` saving at `N=200`; `597 B` / `15.80` ch equiv = `98.73%` of 16 channels at `N=20,000`), and packet-loss sensitivity.
- Run `python3 tlb_iot_benchmark.py --self-test` to verify all 7 wire-length assertions, explicit-nonce origin signature coverage, singleton `m=1 (d=0, 241 B)` proof, empty-block rejection, non-power-of-two last-leaf proof, full ML-DSA-44 origin-to-receipt vector, two-level shared-root `tenant_slot_leaf(slot, leaf_count, tenant_root)` commitment and count-tamper rejection (`417 -> 416`), and strict dual-quorum epoch handover (exact signer-to-signature cardinality, unique incoming keys, threshold/history binding, and non-mutating failure checks) without overwriting the published Final-5 AMD EPYC 7763 timing CSVs.
- Verify file integrity against `SHA256SUMS.txt` (`sha256sum -c SHA256SUMS.txt`) and release archive integrity against `RELEASE_CHECKSUMS_Final-8.txt`.
