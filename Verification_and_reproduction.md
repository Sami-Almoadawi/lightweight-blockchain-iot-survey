# Reproducing the survey

## Manuscript and evidence

Compile `main.tex` with pdfLaTeX until cross-references stabilize (normally three runs). The source includes 11 numbered sections, three appendices, a linked glossary, 7 figures, 22 tables and 127 numbered references. Each bibliography key identifies the same work in references.tex, references.bib, source_register.csv and reference_changes.csv. The reference_changes.csv register maps revision (4) to the current edition.

The PRISMA inputs and 41 core study identities remain fixed. The 30 study rows in Tables 15–19 include 25 core designs and five external industrial exemplars. Table 20 adds the eight core Mobility studies. The complete core register is extraction.csv. Run `python calculations.py` for the flow, year strata, wire budgets and IPv6 reassembly accounting.

## Host benchmarking

From this directory, install the pinned Python dependencies with `python -m pip install -r requirements-benchmark.txt`. Use `TLB_OUT=repeat python tlb_iot_benchmark.py` for a new run in a separate directory. The harness verifies seven object lengths, authentic receipts, upload round trips and one-bit modifications before timing. Both signature implementations use cryptography’s native backend. Ascon-128a uses a pre-standard Python implementation. SP 800-232 conformance has not been tested.

benchmark_environment.json identifies the host, versions, sampling design and conservative coverage. tlb_iot_timing_samples.csv contains every measured duration in nanoseconds. tlb_iot_benchmark_results.csv records the aggregate host timing and separate analytical airtime costs. See Table 10 for the measurement boundaries and Appendix A for the proposed network specification.

## Figures and navigation

The vector masters in figures/ compile directly in pdfLaTeX. `python generate_figures.py` regenerates the six analytical drawings as matching SVG and TikZ. It preserves the PRISMA vector assets. The Word edition embeds every SVG with a matching 384-dpi PNG compatibility rendering. It retains the editable PRISMA drawing group, native Word equations, citation bookmarks and glossary tooltips.

The supplied Word edition already contains all 38 linked Study entries. If a later converter drops these links, `python restore_word_study_links.py input.docx output.docx` uses the appendix and bibliography keys to repair them. On Windows, validate_word_desktop.ps1 can additionally render a local manuscript copy through desktop Word.
