# Genome Splitter — strict-manifest review package evidence

Recorded 2027-01-01. This is a review record, not a release, download recommendation, version bump, signing statement or updater activation.

## Exact scope
- Product version remains 0.2.0.
- Strict-manifest candidate source: `f7ee47ae56a8abce478151479642689b9c7d07c3`.
- Package workflow/script proof commit: `266349609de479259c941e07e737bcb43e9d0030`.
- Proof branch: `verify/genome-strict-review-packages`, unchanged by this record.
- [Native Windows x64 and macOS ARM64 package matrix](https://github.com/JukeNews/genome-splitter/actions/runs/53102381040): success.
- [Ordinary Linux source CI](https://github.com/JukeNews/genome-splitter/actions/runs/53102380980): success. This run is not a Linux review package.
- Locked dependencies and original project license retained. Cargo.lock SHA-256: `a6a622b7eb717e0adc33f084388704c380a360bf538c0dce1c6790962ab9eba3`; project LICENSE SHA-256: `78fefd8c43863fbf2f9e37f40c163fe71b9c03beea7d7868e9b54700f6e1a3e4`.

## Native artifacts

GitHub Actions artifacts are temporary. The outer artifact ZIP and its inner application archive are different files, with distinct hashes. Download through the Actions artifact interface; extract outer ZIP first. Compare the checksums in the receipt against the corresponding file, never against the other archive.

| Property | Windows x86_64 | macOS ARM64 |
|---|---|---|
| Temporary artifact | [18385404631](https://github.com/JukeNews/genome-splitter/actions/runs/53102381040/artifacts/18385404631) | [18386966035](https://github.com/JukeNews/genome-splitter/actions/runs/53102381040/artifacts/18386966035) |
| Expiry, UTC | 2027-01-08 06:45:31 | 2027-01-08 06:45:21 |
| Outer artifact bytes | 672034 | 763665 |
| Outer SHA-256 | `2d598cc9b1c9923fc677c4db4af9f8876bc54bae779083b726930b287b4ef2be` | `e6511c2814e369d746f8341b6474a6893dcdd784bc50effc7001a9189de5bda6` |
| Inner archive | genome-splitter-0.2.0-review-windows-x86_64.zip | genome-splitter-0.2.0-review-macos-arm64.tar.gz |
| Inner bytes | 670408 | 762071 |
| Inner SHA-256 | `3d2e6c8b317fccb81988278b7ceabd6c164d8785ccba74b5eed56483004a647a` | `b7521ebd574babe407153e6bdc2a821d3ddec5e8522fee3af3a26c8d45b25d72` |
| Executable SHA-256 | `67b2710a8012e00ce5d3ee02fa9e4097bab09518316c4c613c42df2fa4e9d942` | `ed89fa852cd0b1e7eee85c3b1dc1e3a83f17ba6b38c3c546e60f71635d199ac9` |
| Dependency packages / distinct notice files | 51 / 30 | 42 / 24 |
| Review README SHA-256 | `4782ef59a3c47be4b2f4550773e269b4031209efa0e2f5fb597151944bfa8a62` | `92437f60c57d56cfff8223c913ca276444accfc935da41131445cbce250a481c` |

Each artifact contains exactly one inner archive, SHA256SUMS.txt, and sanitized REVIEW-RECEIPT.json. Each inner archive contains exactly the native executable, a review-only technical README with dependency notices, the original LICENSE, and the exact existing public update_check.py. The updater helper was included but not invoked. No fixture inputs, generated chunks, raw application logs or private data are packaged.

## Actual observed gates

Both native matrix jobs verified host architecture, the exact four-member archive after extraction, the executable version, and independent hashes. Each extracted executable processed only the repository's five-row synthetic fixture into four chunks. Strict manifest validation succeeded with the same stdout as legacy validation. A deliberately changed persisted digest was rejected by strict validation; legacy validation still accepted its pre-existing contract. Restoring the manifest restored strict success. All listed receipts came from successful jobs, not an unexecuted plan.

An initial package attempt correctly withheld artifacts because the packaged number_prefix 0.4.0 dependency excludes its license file. The corrected package script uses the exact first-party versioned MIT notice, from the [upstream 0.4.0 tag](https://github.com/ogham/rust-number-prefix/blob/v0.4.0/LICENCE), SHA-256 `df8d11b64ecce43b1229cd72745c59513b54ba39f05e3ec7c06780617b7b1fcc`, only for that exact dependency version, repository and SPDX identity. Other missing notices remain blocking.

## Limits and next decision

This evidence applies to the exact candidate and proof commit, not the default branch or existing stable release. No real genome, graphical visual review, updater feed, network update, installation, signing, notarization, or released version was exercised. Strict validation checks persisted metadata and digests against actual content; it does not establish file provenance, authenticity or concurrent filesystem safety. Review archive names intentionally differ from published updater asset names. No tags or releases were created. If temporary artifacts expire, this record retains the evidence and exact proof source, but does not guarantee download availability or a bit-identical rebuild.
