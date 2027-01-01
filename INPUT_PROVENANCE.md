# Genome Splitter: input format and reference-assembly provenance

Genome Splitter accepts the documented five-column, tab-delimited raw genotype format. Files from other providers may be compatible, but separate provider formats have not been verified.

## Meaning of the legacy chunk header

The `AncestryDNA V2.0 GRCh37+` prefix in generated chunks is a legacy file-format marker. It is **not** evidence that an input came from AncestryDNA, used a particular chip version, or uses the GRCh37 reference genome assembly.

The parser validates the shape of each record, accepts supported chromosome codes, and preserves supplied positions. It deliberately omits raw comment text. It does not identify, verify, or convert the reference genome assembly. Keep the original file and its source metadata separately if provenance matters.

Validation compares chunk metadata with the supplied records and checks deterministic framing. Passing validation establishes consistency under this file-format contract; it does not establish provider or assembly provenance.

## Compatibility

The existing literal prefix is retained because the writer and reader require it. Altering it without a versioned migration would change the chunk byte counts and digests and make existing validation incompatible. Treat the prefix as framing, not biological or clinical evidence.

The source notes above describe the current implementation in [parser.rs](src/parser.rs), [chunk.rs](src/chunk.rs), and [lib.rs](src/lib.rs). This note does not change output bytes, accepted input formats, validation behavior, or release artifacts.
