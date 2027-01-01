# Persisted manifest verification (optional)

```text
genome-splitter validate INPUT OUTPUT --verify-manifest
```

This opt-in mode requires the original schema-1 `genome_manifest.json` and
ordinary chunk files. It independently compares the input basename, sorted
record digest and row count; the manifest's chunk identities, ordering, sizes,
counts and saved BLAKE3 digests; and the actual local chunk data. Missing,
unexpected, stale, changed, duplicate and noncanonical entries are rejected.
Only the designated local output directory and its expected chunk files are
used; manifest filenames are not resolved as paths.

The existing `validate` mode and GUI remain compatible with older outputs
without a manifest. Successful validation still reports `VALIDATION PASS`.
This is a local consistency check, not a signature or proof of publisher
authenticity. Use synthetic fixtures for testing; real raw genotype data should
remain private and outside the repository.
