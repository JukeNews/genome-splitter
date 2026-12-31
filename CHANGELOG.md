# Changelog

## 0.1.0

- Initial sanitized Rust implementation.
- Deterministic chromosome-aware chunk writer with integrity index.
- Trait and research/PGx target extraction.
- Summary report, validator command, synthetic fixture, and CI.

## 0.2.0

- Add interactive local ASCII DNA Helix GUI (`genome-splitter gui`) with live enzymatic cleavage visualization across four styles (`ASCII`, `Glitch`, `Dots`, `ATGC`) and five themes.
- Add synthetic multi-chromosome demo fixture (`fixtures/synthetic_demo.txt`) and ATGC intact-to-cleave animation in README (`assets/genome-splitter-atgc.gif`).
- Add zero-dependency, HTTPS-only, SHA-256 verified auto-updater (`genome-splitter update [--check] [--json]` plus GUI `Check update` button) with rollback-safe executable replacement.
- Harden local GUI server with `Host` (DNS rebinding) and `Origin` (CSRF) checks and session-scoped preview directory allowlisting.

## Unreleased

- Add a machine-readable integrity manifest with per-chunk BLAKE3 digests.
- Harden validation so chunk metadata must match the data rows exactly.
- Serialize `--json` output through `serde_json` for safe escaping.

