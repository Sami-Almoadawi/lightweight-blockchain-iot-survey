# Reproducing the survey

## Manuscript and evidence

Compile `main.tex` with pdfLaTeX until cross-references stabilize (normally three runs). The source includes 11 numbered sections, three appendices, a linked glossary, 7 figures, 22 tables and 127 numbered references. Each bibliography key identifies the same work in references.tex, references.bib, source_register.csv and reference_changes.csv. The reference_changes.csv register maps the previous (Final-3) numbering to the current first-citation numbering.

The PRISMA inputs and 41 core study identities remain fixed. The 30 study rows in Tables 16–20 (Appendix B) include 25 core designs and five external industrial exemplars. Table 21 adds the eight core Mobility studies. The complete core register is extraction.csv. Run `python calculations.py` for the flow, year strata, wire budgets and IPv6 reassembly accounting.

## Host benchmarking

From this directory, install the pinned Python dependencies with `python -m pip install -r requirements-benchmark.txt`. Use `TLB_OUT=repeat python tlb_iot_benchmark.py` for a new run in a separate directory. The harness verifies seven object lengths, authentic receipts, upload round trips and one-bit modifications before timing. Both signature implementations use cryptography’s native backend. Ascon-128a uses a pre-standard Python implementation. SP 800-232 conformance has not been tested.

benchmark_environment.json identifies the host, versions, sampling design and conservative coverage. tlb_iot_timing_samples.csv contains every measured duration in nanoseconds. tlb_iot_benchmark_results.csv records the aggregate host timing and separate analytical airtime costs. See Table 10 for the measurement boundaries and Appendix A for the proposed network specification.

## Figures and navigation

The vector masters in figures/ compile directly in pdfLaTeX. `python generate_figures.py` regenerates the six analytical drawings as matching SVG and TikZ. It preserves the PRISMA vector assets. The Word edition embeds every SVG with a matching 384-dpi PNG compatibility rendering. It retains the editable PRISMA drawing group, native Word equations, citation bookmarks and glossary tooltips.

The supplied Word edition already contains all 38 linked Study entries. If a later converter drops these links, `python restore_word_study_links.py input.docx output.docx` uses the appendix and bibliography keys to repair them. On Windows, validate_word_desktop.ps1 can additionally render a local manuscript copy through desktop Word.

## Final-6 Verification Updates

- `tlb_iot_benchmark.py --self-test` executes all 7 wire-length checks plus 6 Appendix A boundary tests (`m=0` empty-block rejection, `m=1` singleton `d=0` 241 B receipt, `m=17` last-leaf proof, explicit-nonce tamper rejection under origin signature, full ML-DSA-44 origin-to-receipt vector, and stateful stale-epoch/rollback rejection) without overwriting the published AMD EPYC 7763 timing CSVs.
- `calculations.py` additionally verifies the 38-row `domain_evidence.csv` (33 core + 5 industrial), 200-device weighted mean downlink (`819.52` vs. `848` on-air B), and separate 4-tenant root alternatives (`337 B` at N=200; `529 B` / `14.464` channel equivalents at N=20,000).
- `SHA256SUMS.txt` provides per-file SHA-256 digests for all release artifacts.

## Final-7 Verification Updates

- `calculations.py` asserts exact 1-to-1 alignment of all 127 keys in `source_register.csv` and `reference_changes.csv` against the compiled bibliography (`ir=7`, `f204=9`, `In5=41`, `edm=78`, `Bu5=80`), plus the `597 B` (9 frames) vs. `604/605 B` shared-root threshold and `655.80` air B within-tenant weighted mean.
- `tlb_iot_benchmark.py --self-test` verifies two-level shared-root receipts (`597 B` with empty tenant slot), unauthorized future epochs, conflicting same-height roots, checkpoint restart restoration, and dual-quorum epoch handover.
- Published timing CSVs (`tlb_iot_benchmark_results.csv`, `tlb_iot_timing_samples.csv`, `benchmark_environment.json`) preserve the original Final-5 AMD EPYC 7763 run prior to the Final-6 explicit-nonce signature-input update; rerun `python3 tlb_iot_benchmark.py` on OpenSSL 4.0.1 to regenerate timings for the updated explicit-nonce path.

## Final-8 Verification Updates

- `tlb_iot_benchmark.py` (`authorize_epoch_transition`) enforces exact signer-to-signature cardinality (`len(old_sigs) == len(old_idx) == old_quorum_q`, `len(new_sigs) == len(new_idx) == new_quorum_q`), strictly unique incoming validator keys, and explicit `new_quorum_q` + `last_block_root` + `finalized_history_commitment` binding in `handover_msg`, backed by negative tests verifying that failed transitions never mutate `validator_pks` or `export_checkpoint()`.
- `tlb_iot_benchmark.py` (`build_super_tree` / `verify_shared_root_receipt_ed25519`) authenticates `(tenant_slot, tenant_leaf_count, tenant_root)` inside each upper leaf via `tenant_slot_leaf` with zero extra wire bytes (still `597 B` / 9 frames), backed by a negative test mutating `tenant_leaf_count` (`417 -> 416`, same `d_local=9`) that confirms rejection. Shared-root freshness state is maintained separately from the flat receipt guard, and durable crash recovery remains a deployment obligation outside the in-memory guard.
- `calculations.py` adds direct `main.aux` `\bibcite` 127/127 cross-checking (when `main.aux` is present), `N=200` shared-root weighted mean (`780.80` on-air B, `4.72%` saving), and `N=20,000` shared-root `15.80` channel equivalents (`98.73%` of 16 idealized channels).
- `restore_word_study_links.py` is updated to assert all `38` linked Study entries (`Tables 16–20` [30 rows] + `Table 21` [8 Mobility rows]).
