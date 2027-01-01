//! Opt-in integrity checks for the persisted schema-1 manifest.
use std::collections::BTreeSet;
use std::fs;
use std::io::Read;
use std::path::Path;

use serde::Deserialize;

use crate::{Chromosome, ChunkInfo, Error, SnpRecord, digest_records};

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SavedManifest {
    schema_version: u8,
    generator: String,
    input_filename: String,
    total_rows: usize,
    max_chunk_bytes: usize,
    raw_digest: String,
    chunks: Vec<SavedChunk>,
    #[serde(rename = "extraction")]
    _extraction: serde_json::Value,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SavedChunk {
    filename: String,
    chromosome: u8,
    start_position: u64,
    end_position: u64,
    snp_count: usize,
    size_bytes: usize,
    digest: String,
}

/// Validated manifest metadata, used only as data and never to open a named path.
#[derive(Debug)]
pub struct ManifestExpectation {
    saved: SavedManifest,
    names: BTreeSet<String>,
}

fn invalid(message: &str) -> Error {
    Error::Validation(message.to_owned())
}

fn validate_chunk_metadata(chunk: &SavedChunk) -> Result<(), Error> {
    let chromosome = Chromosome::from_code(chunk.chromosome)?;
    let prefix = format!("{}_p", chromosome.filename_label());
    let part = chunk
        .filename
        .strip_prefix(&prefix)
        .and_then(|suffix| suffix.strip_suffix(".txt"))
        .and_then(|digits| digits.parse::<usize>().ok())
        .filter(|part| *part > 0)
        .ok_or_else(|| invalid("invalid persisted chunk filename"))?;
    if chunk.filename != format!("{prefix}{part:02}.txt")
        || chunk.start_position > chunk.end_position
        || chunk.snp_count == 0
        || chunk.size_bytes == 0
        || chunk.digest.len() != 64
        || !chunk
            .digest
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
    {
        return Err(invalid("invalid persisted chunk metadata"));
    }
    Ok(())
}

fn read_bounded(output: &Path, rows: usize) -> Result<Vec<u8>, Error> {
    if !fs::symlink_metadata(output)?.is_dir() {
        return Err(invalid(
            "manifest verification requires an ordinary output directory",
        ));
    }
    let path = output.join("genome_manifest.json");
    if !fs::symlink_metadata(&path)?.is_file() {
        return Err(invalid("persisted manifest is not a regular file"));
    }
    // The writer emits at most one chunk entry for each input row; its fixed
    // metadata fits comfortably within this per-row bound even for tiny chunks.
    let limit = rows
        .checked_mul(1024)
        .and_then(|bytes| bytes.checked_add(16 * 1024))
        .ok_or_else(|| invalid("manifest size bound overflow"))?;
    let limit64 = u64::try_from(limit).map_err(|_| invalid("manifest size bound overflow"))?;
    let file = fs::File::open(&path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.len() > limit64 {
        return Err(invalid(
            "persisted manifest exceeds its size bound or is not a regular file",
        ));
    }
    let mut bytes = Vec::new();
    file.take(
        limit64
            .checked_add(1)
            .ok_or_else(|| invalid("manifest size bound overflow"))?,
    )
    .read_to_end(&mut bytes)?;
    if bytes.len() > limit {
        return Err(invalid("persisted manifest exceeds its size bound"));
    }
    Ok(bytes)
}

impl ManifestExpectation {
    /// Read only the fixed manifest file, validate its schema and input identity,
    /// and seal the complete expected chunk name set before any chunk reads.
    ///
    /// # Errors
    /// Returns an error for an absent, malformed or inconsistent manifest.
    pub fn read(output: &Path, input: &Path, records: &[SnpRecord]) -> Result<Self, Error> {
        let bytes = read_bounded(output, records.len())?;
        let saved: SavedManifest = serde_json::from_slice(&bytes)
            .map_err(|_| invalid("invalid persisted manifest schema"))?;
        let input_filename = input
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("input.txt");
        if saved.schema_version != 1
            || saved.generator != env!("CARGO_PKG_NAME")
            || saved.input_filename != input_filename
            || saved.total_rows != records.len()
            || saved.raw_digest != digest_records(records)
            || saved.chunks.len() > records.len()
        {
            return Err(invalid(
                "persisted manifest does not match the input or schema",
            ));
        }
        let mut names = BTreeSet::new();
        let mut count = 0usize;
        for chunk in &saved.chunks {
            validate_chunk_metadata(chunk)?;
            if !names.insert(chunk.filename.clone()) {
                return Err(invalid("duplicate persisted chunk entry"));
            }
            count = count
                .checked_add(chunk.snp_count)
                .ok_or_else(|| invalid("persisted chunk count overflow"))?;
        }
        if count != records.len() {
            return Err(invalid("persisted chunk counts do not match the input"));
        }
        Ok(Self { saved, names })
    }

    /// Check directory-entry membership without treating manifest text as a path.
    #[must_use]
    pub fn permits_chunk(&self, filename: &str) -> bool {
        self.names.contains(filename)
    }

    /// Compare the persisted entries with independently observed local chunks.
    ///
    /// # Errors
    /// Returns an error for a missing, changed or reordered chunk or digest.
    pub fn verify_chunks(&self, actual: &[ChunkInfo]) -> Result<(), Error> {
        if self.saved.chunks.len() != actual.len()
            || self.saved.max_chunk_bytes
                != actual.iter().map(|c| c.size_bytes).max().unwrap_or(0)
        {
            return Err(invalid("persisted manifest chunk census differs"));
        }
        for (saved, observed) in self.saved.chunks.iter().zip(actual) {
            if saved.filename != observed.filename
                || saved.chromosome != observed.chromosome.code()
                || saved.start_position != observed.start_position
                || saved.end_position != observed.end_position
                || saved.snp_count != observed.snp_count
                || saved.size_bytes != observed.size_bytes
                || saved.digest != observed.digest
            {
                return Err(invalid("persisted chunk metadata or digest differs"));
            }
        }
        Ok(())
    }
}
