# Optional Blood byte-budget oracle

A deliberately small **experimental development oracle**, not a new runtime dependency of genome-splitter. It independently checks one generic byte-ceiling predicate: whether four already-counted components fit inside an explicit unsigned byte budget, including equality. It never accepts records, genotypes, paths, identifiers, text, or files. The normal Rust parser, writer, digest/validation, sorting, CLI, CI and release remain untouched. Do not pass real genomic data into any test; the only fixtures are synthetic integer byte counts.

Recommended experiment compiler: verified [Blood v0.0.24](https://github.com/anomalyco/blood/releases/tag/v0.0.24), official Linux x86-64 archive SHA256 `e17a873659d8efbc8b772a50fdfda5d4caa34918f03d69b7bbc519028aceda94`; compiler SHA256 `d3a0e24a5fc91c127fc4adf8ea4be7aa233795ffec217e6ed886522de62c35c9`. Use a trusted isolated Clang 19 toolchain. From this package:

```sh
blood check
blood --frozen check
blood --frozen test --engine vm
blood --frozen test --engine native
mkdir -p bin
blood --frozen build byte_budget.decision --release --emit cdylib --emit-header bin/byte_budget.h -o bin/libbyte_budget.so
python native_parity.py bin/libbyte_budget.so
```

The Linux build's C ABI is five uint64 byte counts, returning 1 for fit, 2 for exceeds, and no valid 0; query compiler's trap status immediately on the same thread. The native Python harness only consumes synthetic fixture values. Private source-only candidate; no native binaries checked into repository. Linux x64 author verification: 3/3 VM and native; 130,901 native synthetic fixtures exact same result streams as prior tested .22/.23; two clean .24 ELF/header builds byte-identical. This is not a Windows release or a full-app Rust parity claim. Foundation compiler audit recommends .24 for new experiments; do not introduce unverified cross-platform runtime dependencies or rewrite existing releases. The existing repository root MITNC-1.0 license remains authoritative.
