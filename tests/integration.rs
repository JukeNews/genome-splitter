use std::fs::{self, OpenOptions};
use std::io::Write;

use genome_splitter::{DEFAULT_MAX_CHUNK_BYTES, RunOptions, parse_raw_file, run};

#[test]
fn synthetic_run_is_sorted_and_complete() {
    let temp = tempfile::tempdir().expect("tempdir");
    let output = temp.path().join("out");
    let input = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/synthetic_raw.txt");
    let summary = run(&RunOptions {
        input,
        output_dir: output.clone(),
        max_chunk_bytes: DEFAULT_MAX_CHUNK_BYTES,
        write_extracts: true,
    })
    .expect("run");
    assert_eq!(summary.total_rows, 5);
    assert_eq!(summary.chunk_count, 4);
    assert!(summary.max_chunk_bytes < DEFAULT_MAX_CHUNK_BYTES);
    let index = fs::read_to_string(output.join("INDEX_genome_chunks.md")).expect("index");
    assert!(index.contains("Result: **PASS**"));
    assert!(
        !index.contains("|\n\n|"),
        "chunk rows must stay in one table"
    );
    let manifest = fs::read_to_string(output.join("genome_manifest.json")).expect("manifest");
    assert!(manifest.contains("\"schema_version\": 1"));
    assert!(manifest.contains("\"digest\":"));
    let first_chunk = fs::read_to_string(output.join("chr01_p01.txt")).expect("chunk");
    assert!(first_chunk.contains("rs100\t1\t10\tAA"));
    assert!(first_chunk.contains("rs150\t1\t15\tGA"));
}

#[test]
fn chunk_header_parser_rejects_metadata_drift() {
    let parsed = genome_splitter::parse_header_line(
        "# AncestryDNA V2.0 GRCh37+ | Chunk: chr01_p01.txt | Chr: 1 | Pos: 10-15 | SNPs: 2",
    )
    .expect("valid header");
    assert_eq!(parsed.0, "chr01_p01.txt");
    assert_eq!(parsed.1.code(), 1);
    assert_eq!(parsed.2, 10);
    assert_eq!(parsed.3, 15);
    assert_eq!(parsed.4, 2);
    assert!(genome_splitter::parse_header_line("# broken").is_err());
    assert!(
        genome_splitter::parse_header_line(
            "# AncestryDNA V2.0 GRCh37+ | Chunk: ../escape.txt | Chr: 1 | Pos: 10-15 | SNPs: 2"
        )
        .is_err()
    );
}

#[test]
fn chunk_digest_detects_tampering() {
    let temp = tempfile::tempdir().expect("tempdir");
    let output = temp.path().join("out");
    fs::create_dir_all(&output).expect("output dir");
    let input = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/synthetic_raw.txt");
    let parsed = parse_raw_file(&input).expect("parse");
    let chunks = genome_splitter::write_chunks(
        &output,
        &parsed.records,
        &genome_splitter::ChunkOptions {
            max_bytes: DEFAULT_MAX_CHUNK_BYTES,
        },
    )
    .expect("write chunks");
    let mut file = OpenOptions::new()
        .append(true)
        .open(output.join(&chunks[0].filename))
        .expect("open chunk");
    file.write_all(b"tamper").expect("tamper chunk");
    let error = genome_splitter::validate_written_chunks(&output, &parsed.records, &chunks)
        .expect_err("tampered chunk must fail validation");
    assert!(error.to_string().contains("digest changed"));
}

#[test]
fn a_small_ceiling_splits_without_losing_rows() {
    let temp = tempfile::tempdir().expect("tempdir");
    let output = temp.path().join("out");
    let input = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/synthetic_raw.txt");
    let summary = run(&RunOptions {
        input,
        output_dir: output,
        max_chunk_bytes: 120,
        write_extracts: false,
    })
    .expect("run");
    assert!(summary.chunk_count > 4);
    assert_eq!(summary.total_rows, 5);
}

#[test]
fn malformed_input_fails_loudly() {
    let temp = tempfile::tempdir().expect("tempdir");
    let input = temp.path().join("bad.txt");
    fs::write(
        &input,
        "rsid\tchromosome\tposition\tallele1\tallele2\nrs1\t99\t1\tA\tA\n",
    )
    .expect("write");
    let error = parse_raw_file(&input).expect_err("invalid chromosome must fail");
    assert!(error.to_string().contains("chromosome code 99"));
}

#[test]
fn multi_character_alleles_fail_before_writing() {
    let temp = tempfile::tempdir().expect("tempdir");
    let input = temp.path().join("bad-allele.txt");
    fs::write(
        &input,
        "rsid\tchromosome\tposition\tallele1\tallele2\nrs1\t1\t1\tAA\tA\n",
    )
    .expect("write");
    let error = parse_raw_file(&input).expect_err("multi-character allele must fail");
    assert!(error.to_string().contains("single-character allele"));
}

#[test]
fn rerun_refuses_to_modify_existing_output() {
    let temp = tempfile::tempdir().expect("tempdir");
    let input = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/synthetic_raw.txt");
    let mut options = RunOptions {
        input,
        output_dir: temp.path().join("out"),
        max_chunk_bytes: DEFAULT_MAX_CHUNK_BYTES,
        write_extracts: true,
    };
    run(&options).expect("first run");
    let manifest = options.output_dir.join("genome_manifest.json");
    let before = fs::read(&manifest).expect("original manifest");
    options.write_extracts = false;
    let error = run(&options).expect_err("nonempty output must be rejected");
    assert!(error.to_string().contains("output directory must be empty"));
    assert_eq!(fs::read(manifest).expect("preserved manifest"), before);
}

#[test]
fn cli_validates_three_digit_chunk_numbers() {
    use std::fmt::Write as _;
    use std::process::Command;

    let temp = tempfile::tempdir().expect("tempdir");
    let input = temp.path().join("synthetic.tsv");
    let output = temp.path().join("out");
    let mut data = String::from("rsid\tchromosome\tposition\tallele1\tallele2\n");
    for i in 1..=150 {
        writeln!(data, "rs{i:06}\t1\t{i}\tA\tA").expect("synthetic row");
    }
    fs::write(&input, data).expect("write synthetic input");
    for command in ["run", "validate"] {
        let result = Command::new(env!("CARGO_BIN_EXE_genome-splitter"))
            .arg(command)
            .arg(&input)
            .arg(&output)
            .args(["--max-bytes", "120"])
            .output()
            .expect("run CLI");
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
        assert!(output.join("chr01_p100.txt").is_file());
    }
}

fn manifest_fixture() -> (tempfile::TempDir, std::path::PathBuf, std::path::PathBuf) {
    let temp = tempfile::tempdir().expect("tempdir");
    let input = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/synthetic_raw.txt");
    let output = temp.path().join("output");
    run(&RunOptions {
        input: input.clone(),
        output_dir: output.clone(),
        max_chunk_bytes: DEFAULT_MAX_CHUNK_BYTES,
        write_extracts: true,
    })
    .expect("synthetic fixture run");
    (temp, input, output)
}

fn validate_cli(
    input: &std::path::Path,
    output: &std::path::Path,
    strict: bool,
) -> std::process::Output {
    let mut command = std::process::Command::new(env!("CARGO_BIN_EXE_genome-splitter"));
    command.arg("validate").arg(input).arg(output);
    if strict {
        command.arg("--verify-manifest");
    }
    command.output().expect("CLI validate")
}

#[test]
fn persisted_manifest_opt_in_preserves_legacy_output_and_missing_manifest() {
    let (_temp, input, output) = manifest_fixture();
    let normal = validate_cli(&input, &output, false);
    let strict = validate_cli(&input, &output, true);
    assert!(normal.status.success());
    assert!(strict.status.success());
    assert_eq!(normal.stdout, strict.stdout);
    fs::remove_file(output.join("genome_manifest.json")).expect("remove synthetic manifest");
    assert!(validate_cli(&input, &output, false).status.success());
    assert!(!validate_cli(&input, &output, true).status.success());
}

#[test]
fn persisted_manifest_rejects_stale_duplicate_missing_and_noncanonical_entries() {
    use serde_json::{Value, json};

    let (_temp, input, output) = manifest_fixture();
    let path = output.join("genome_manifest.json");
    let original = fs::read(&path).expect("original synthetic manifest");
    let manifest: Value = serde_json::from_slice(&original).expect("parse");
    let mut variants = Vec::new();

    let mut changed = manifest.clone();
    changed["chunks"][0]["digest"] = json!("0".repeat(64));
    variants.push(changed);
    let mut changed = manifest.clone();
    changed["raw_digest"] = json!("0".repeat(64));
    variants.push(changed);
    let mut changed = manifest.clone();
    changed["input_filename"] = json!("different-synthetic.txt");
    variants.push(changed);
    let mut changed = manifest.clone();
    changed["chunks"][0]["size_bytes"] = json!(1);
    variants.push(changed);
    let mut changed = manifest.clone();
    let entries = changed["chunks"].as_array_mut().expect("chunks");
    let duplicate = entries[0].clone();
    entries[1] = duplicate;
    variants.push(changed);
    let mut changed = manifest.clone();
    assert!(
        changed["chunks"]
            .as_array_mut()
            .expect("chunks")
            .pop()
            .is_some()
    );
    variants.push(changed);
    let mut changed = manifest.clone();
    changed["chunks"][0]["filename"] = json!("../unrelated-synthetic.txt");
    variants.push(changed);
    let mut changed = manifest.clone();
    changed["chunks"][0]["filename"] = json!("chr01_p99.txt");
    variants.push(changed);

    for changed in variants {
        fs::write(&path, serde_json::to_vec(&changed).expect("serialize")).expect("fixture");
        assert!(!validate_cli(&input, &output, true).status.success());
        assert!(validate_cli(&input, &output, false).status.success());
    }
    fs::write(&path, &original).expect("restore");
    assert!(validate_cli(&input, &output, true).status.success());
}

#[test]
fn persisted_manifest_refuses_unexpected_and_missing_local_chunks() {
    let (_temp, input, output) = manifest_fixture();
    let extra = output.join("chr01_p99.txt");
    fs::write(&extra, b"unrelated synthetic fixture").expect("extra");
    let result = validate_cli(&input, &output, true);
    assert!(!result.status.success());
    assert!(String::from_utf8_lossy(&result.stderr).contains("unexpected chunk"));
    fs::remove_file(extra).expect("remove extra");
    fs::remove_file(output.join("chr01_p01.txt")).expect("remove chunk");
    assert!(!validate_cli(&input, &output, true).status.success());
}

#[cfg(unix)]
#[test]
fn persisted_manifest_refuses_symlink_chunk_and_manifest() {
    use std::os::unix::fs::symlink;

    let (temp, input, output) = manifest_fixture();
    let chunk = output.join("chr01_p01.txt");
    let backup = temp.path().join("synthetic-copy.txt");
    fs::rename(&chunk, &backup).expect("isolate synthetic chunk");
    symlink(&backup, &chunk).expect("synthetic link");
    let refused = validate_cli(&input, &output, true);
    assert!(!refused.status.success());
    assert!(String::from_utf8_lossy(&refused.stderr).contains("ordinary chunk files"));
    fs::remove_file(&chunk).expect("remove link");
    fs::rename(&backup, &chunk).expect("restore");
    assert!(validate_cli(&input, &output, true).status.success());
    let manifest = output.join("genome_manifest.json");
    fs::rename(&manifest, &backup).expect("isolate synthetic manifest");
    symlink(&backup, &manifest).expect("synthetic link");
    let refused = validate_cli(&input, &output, true);
    assert!(!refused.status.success());
    assert!(String::from_utf8_lossy(&refused.stderr).contains("manifest is not a regular file"));
}
