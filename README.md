# genome-splitter

![ATGC DNA double helix cleaved into verified chromosome segments](assets/genome-splitter-atgc.gif)

`genome-splitter` is a small Rust command-line tool and local ASCII Helix GUI that splits large compatible raw genotype files into smaller, organized chunks for LLM-assisted workflows. Instead of handling one oversized file, you can work with manageable portions one at a time, with an index to keep track of them.

Testing uses synthetic fixtures in the AncestryDNA-style tab-delimited raw genotype format. Files from other providers may work if they match the [documented input format](#input-contract), but have not been verified separately. Other formats are not guaranteed.

Chunking does not anonymize genetic information or guarantee that a chunk fits an LLM’s context window.

It is designed around a strict privacy boundary:

- no raw genome, generated genotype output, or user path is committed;
- rsIDs are preserved exactly, including the `rs` prefix;
- every output chunk is tab-delimited, chromosome-pure, and capped at 350 KiB
  by default;
- chunk order, filenames, headers, reports, and digests are deterministic;
- reports contain derived counts, not absolute local paths;
- clinical and pharmacogenomic outputs are research-oriented extracts, not
  diagnoses or treatment instructions.

## Quick start

```powershell
cargo run --release -- run .\AncestryDNA_raw.txt .\genome-derived
cargo run --release -- validate .\AncestryDNA_raw.txt .\genome-derived
cargo run --release -- gui
cargo run --release -- update --check
cargo run --release -- update
```

<!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated-section:v1:360aa1557bcc0d7ccfe18c9a3115d413b28c328d5872475a6bdcbcf60db76ced -->

Choose a new or empty output directory for each run. A nonempty
directory is rejected before any output is written, so earlier results
stay intact.

The output directory contains:

<!-- /coderabbit-ai-generated:v1 -->

- `chr01_p01.txt` … `chr26_MT_pNN.txt`: compact, searchable chunks;
- `INDEX_genome_chunks.md`: file table and row-count integrity proof;
- `genome_manifest.json`: machine-readable run metadata and per-chunk BLAKE3 digests;
- `beyond_health_traits_extract.txt`: non-clinical trait-oriented panel;
- `extended_clinical_pgx_extract.txt`: clearly labelled research/PGx panel;
- `genome_summary_stats.md`: derived counts and panel coverage.

Use `--max-bytes` to choose a smaller ceiling for stricter indexing limits,
or `--no-extract` when only chunks are needed. `--json` prints a compact
machine-readable run summary for automation.

## Interactive ASCII Helix GUI

Run `genome-splitter gui` to open the local-only web studio (`http://127.0.0.1:8765`, zero external uploads). It renders a 60fps 3D rotating double helix in four switchable styles (`ASCII`, `Glitch`, `Dots`, `ATGC`) and five themes (`Obsidian`, `Biolum`, `UV`, `Solar`, `Emerald`), cleaves the helix live into clickable chromosome-pure segments, inspects generated TSV/manifest/extract files, verifies BLAKE3 digests, and includes a one-click SHA-256 verified update check.

## Auto-updater

Check or install the latest verified GitHub release (Windows x64, macOS Apple Silicon & Intel, and Linux x86_64 & arm64) at any time:

```powershell
genome-splitter update --check
genome-splitter update
```

Updates are downloaded strictly over HTTPS from `JukeNews/genome-splitter` releases and verified with a pure-Rust FIPS 180-4 SHA-256 check against `SHA256SUMS.txt` before replacing the executable (keeping a rollback backup on Windows during the swap).

## Input contract

The parser accepts five tab-delimited columns:

```text
rsid    chromosome    position    allele1    allele2
```

Chromosome codes `1`–`26` map to `1`–`22`, `X`, `Y`, `PAR`, and `MT`.
Comment lines and a single header row are accepted. Invalid rows fail loudly;
there are no silent defaults.

## Verification model

Records are sorted by chromosome, position, rsID, and alleles before writing.
The writer then re-reads every chunk and compares it with the sorted input.
The index and summary report both expose the total row count, chunk sum, and
largest chunk size. The JSON manifest adds a stable per-chunk BLAKE3 check and
the sorted-record digest without publishing the genome itself. `validate`
re-parses chunk metadata and verifies that each header agrees with its data.

## Development

```powershell
cargo fmt --all -- --check
cargo test --all-targets
cargo clippy --all-targets --all-features -- -D warnings
```

The fixture data under `fixtures/` is synthetic and contains no personal
genome data. Keep real raw files outside the repository and add them to the
local ignore file before running experiments.

## Scope and safety

This project is a file-format and extraction utility. It does not interpret
genotypes, provide medical advice, or validate clinical claims. Confirm any
health or medication decision with a qualified professional and a current
clinical source.

## Support

If this utility is useful, optional support for general open-source
development is welcome through [Ko-fi](https://ko-fi.com/juke). Donations
are voluntary and never required.

- **[GoFundMe](https://gofund.me/267a0abd9)** — help me pay for my medical bills (optional and never required).


## Optional automatic update checks

Run `python -I update_check.py --watch` in a terminal with Python 3.10 or newer.
It checks GitHub immediately and every 24 hours while open. Stop with Ctrl+C.
Use `python -I update_check.py --check` for one read-only check.
The companion runs separately so using the app does not start this network check.

In a Git checkout, review the displayed comparison before typing `yes`.
Only a clean main branch can fast-forward to the exact commit you approved.
Rebuild or restart after updating. No dependencies are installed automatically.
In a downloaded copy, or with `--release`, only stable numeric releases are offered.
Approval opens the official release page. Choose and install the appropriate package there.
No response means no installation. The checker never asks for account details.
