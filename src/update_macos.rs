//! Native Mac ARM64 update candidate. No archive member is extracted to a path.
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::process::{Command, Stdio};

use anyhow::{Context, Result, bail};

use super::{BINARY_NAME, MAC_ASSET, UpdateCheck, UpdateResult, sha256_hex, staged_target_path};

const ROOT: &str = "genome-splitter-macos-arm64";
const MEMBER: &str = "genome-splitter-macos-arm64/genome-splitter";
const MAX_ARCHIVE: usize = 16 * 1024 * 1024;
const MAX_TAR: usize = 64 * 1024 * 1024;

fn bounded_output(command: &mut Command, limit: usize) -> Result<Vec<u8>> {
    let max = u64::try_from(limit)?
        .checked_add(1)
        .context("invalid limit")?;
    let mut child = command
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    let mut bytes = Vec::new();
    let read = child
        .stdout
        .take()
        .context("missing command output")?
        .take(max)
        .read_to_end(&mut bytes);
    if read.is_err() || bytes.len() > limit {
        let _ = child.kill();
        let _ = child.wait();
        read?;
        bail!("command output exceeds its size limit");
    }
    if !child.wait()?.success() {
        bail!("update command failed");
    }
    Ok(bytes)
}

pub(super) fn download(url: &str, limit: usize) -> Result<Vec<u8>> {
    let limit_text = limit.to_string();
    bounded_output(
        Command::new("/usr/bin/curl").args([
            "-q",
            "-fsSL",
            "--proto",
            "=https",
            "--proto-redir",
            "=https",
            "--tlsv1.2",
            "--max-time",
            "120",
            "--max-filesize",
            &limit_text,
            "-H",
            "User-Agent: genome-splitter-updater",
            "-H",
            "Accept: application/vnd.github+json",
            url,
        ]),
        limit,
    )
}

fn unique_checksum(text: &str) -> Result<String> {
    let mut found = None;
    for line in text.lines() {
        let mut parts = line.split_whitespace();
        let (Some(hash), Some(name)) = (parts.next(), parts.next()) else {
            continue;
        };
        if name.strip_prefix('*').unwrap_or(name) != MAC_ASSET {
            continue;
        }
        if found.is_some()
            || parts.next().is_some()
            || hash.len() != 64
            || !hash.bytes().all(|b| b.is_ascii_hexdigit())
        {
            bail!("invalid or duplicate macOS checksum entry");
        }
        found = Some(hash.to_ascii_lowercase());
    }
    found.context("missing macOS archive checksum")
}

fn verify_checksum(bytes: &[u8], expected: &str) -> Result<()> {
    if sha256_hex(bytes) != expected {
        bail!("macOS archive checksum mismatch");
    }
    Ok(())
}

fn write_new(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}

fn verify_mach_header(bytes: &[u8]) -> Result<()> {
    let Some(header) = bytes.get(..32) else {
        bail!("truncated Mach-O header");
    };
    let field = |offset: usize| -> Result<u32> {
        Ok(u32::from_le_bytes(header[offset..offset + 4].try_into()?))
    };
    if field(0)? != 0xfeed_facf || field(4)? != 0x0100_000c || field(12)? != 2 {
        bail!("update must be a thin native ARM64 Mach-O executable");
    }
    let commands = usize::try_from(field(20)?)?;
    if field(16)? == 0 || commands < 8 || 32 + commands > bytes.len() {
        bail!("invalid Mach-O load command envelope");
    }
    Ok(())
}

fn member_type(name: &str) -> Option<char> {
    match name {
        ROOT | "genome-splitter-macos-arm64/" => Some('d'),
        MEMBER
        | "genome-splitter-macos-arm64/README.md"
        | "genome-splitter-macos-arm64/LICENSE"
        | "genome-splitter-macos-arm64/update_check.py" => Some('-'),
        _ => None,
    }
}

fn validate_listing(text: &str, verbose: bool) -> Result<()> {
    let mut seen = std::collections::BTreeSet::new();
    for line in text.lines() {
        let (name, kind) = if verbose {
            (
                line.split_whitespace()
                    .last()
                    .context("empty tar listing")?,
                line.chars().next().context("empty tar listing")?,
            )
        } else {
            (
                line,
                member_type(line).context("unexpected archive member")?,
            )
        };
        if member_type(name) != Some(kind) || !seen.insert(name.trim_end_matches('/')) {
            bail!("unexpected, repeated or non-regular macOS archive member");
        }
    }
    if seen.len() != 5 {
        bail!("incomplete Mac package membership");
    }
    Ok(())
}

fn unpack_binary(archive_bytes: &[u8], work: &Path) -> Result<Vec<u8>> {
    if archive_bytes.is_empty() || archive_bytes.len() > MAX_ARCHIVE {
        bail!("macOS archive size out of bounds");
    }
    let compressed = work.join(MAC_ASSET);
    let tar = work.join("payload.tar");
    write_new(&compressed, archive_bytes)?;
    let raw = bounded_output(
        Command::new("/usr/bin/gzip").arg("-dc").arg(&compressed),
        MAX_TAR,
    )?;
    write_new(&tar, &raw)?;

    let listing = bounded_output(Command::new("/usr/bin/tar").arg("-tf").arg(&tar), 16_384)?;
    validate_listing(&String::from_utf8(listing)?, false)?;
    let details = bounded_output(Command::new("/usr/bin/tar").arg("-tvf").arg(&tar), 16_384)?;
    validate_listing(&String::from_utf8(details)?, true)?;
    let binary = bounded_output(
        Command::new("/usr/bin/tar")
            .arg("-xOf")
            .arg(&tar)
            .arg(MEMBER),
        MAX_TAR,
    )?;
    verify_mach_header(&binary)?;
    Ok(binary)
}

fn replace(current: &Path, bytes: &[u8]) -> Result<()> {
    if !fs::symlink_metadata(current)?.is_file() {
        bail!("current executable is not a regular file");
    }
    let staged = staged_target_path(current);
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&staged)?;
    let result = (|| -> Result<()> {
        file.write_all(bytes)?;
        file.sync_all()?;
        file.set_permissions(fs::Permissions::from_mode(0o755))?;
        fs::rename(&staged, current)?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&staged);
    }
    result
}

fn required_assets(check: &UpdateCheck) -> Result<(&str, &str)> {
    let asset = check
        .asset_url
        .as_deref()
        .context("release has no Mac ARM64 asset")?;
    let sums = check
        .checksums_url
        .as_deref()
        .context("release is missing SHA256SUMS.txt")?;
    Ok((asset, sums))
}

pub(super) fn apply(check: UpdateCheck, current: &Path) -> Result<UpdateResult> {
    let (asset_url, sums_url) = required_assets(&check)?;
    let checksum = unique_checksum(&String::from_utf8(download(sums_url, 256 * 1024)?)?)?;
    let archive = download(asset_url, MAX_ARCHIVE)?;
    verify_checksum(&archive, &checksum)?;

    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_nanos();
    let work = std::env::temp_dir().join(format!(
        "genome-splitter-mac-update-{}-{stamp}",
        std::process::id()
    ));
    fs::DirBuilder::new().mode(0o700).create(&work)?;
    let result = (|| -> Result<UpdateResult> {
        let bytes = unpack_binary(&archive, &work)?;
        replace(current, &bytes)?;
        Ok(UpdateResult {
            updated: true,
            previous_version: check.current_version,
            new_version: check.latest_version,
            executable_path: current.display().to_string(),
            message: format!(
                "Updated to {}. Restart {BINARY_NAME} to use the new version.",
                check.latest_tag
            ),
        })
    })();
    let _ = fs::remove_dir_all(&work);
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_asset_or_checksum_refuses_before_download() {
        let mut status = UpdateCheck {
            current_version: "0.2.0".to_owned(),
            latest_version: "0.2.1".to_owned(),
            latest_tag: "v0.2.1".to_owned(),
            update_available: true,
            release_url: String::new(),
            asset_name: MAC_ASSET.to_owned(),
            asset_url: None,
            checksums_url: None,
        };
        assert!(required_assets(&status).is_err());
        status.asset_url = Some("synthetic asset".to_owned());
        assert!(required_assets(&status).is_err());
        status.checksums_url = Some("synthetic checksum".to_owned());
        assert!(required_assets(&status).is_ok());
    }

    #[test]
    fn exact_checksum_required() {
        let data = b"synthetic package bytes";
        let hash = sha256_hex(data);
        let line = format!("{hash}  {MAC_ASSET}\n");
        assert_eq!(unique_checksum(&line).unwrap(), hash);
        assert!(verify_checksum(data, &hash).is_ok());
        assert!(verify_checksum(b"different", &hash).is_err());
        assert!(unique_checksum("").is_err());
        assert!(unique_checksum(&format!("{line}{line}")).is_err());
        assert!(unique_checksum(&format!("bad  {MAC_ASSET}\n")).is_err());
    }

    #[test]
    fn native_archive_streams_only_verified_member() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join(ROOT);
        fs::create_dir(&root).unwrap();
        let sample = fs::read(std::env::current_exe().unwrap()).unwrap();
        verify_mach_header(&sample).unwrap();
        fs::write(root.join(BINARY_NAME), &sample).unwrap();
        for name in ["README.md", "LICENSE", "update_check.py"] {
            fs::write(root.join(name), b"synthetic").unwrap();
        }
        let archive = temp.path().join("fixture.tar.gz");
        let make_archive = || {
            assert!(
                Command::new("/usr/bin/tar")
                    .env("COPYFILE_DISABLE", "1")
                    .arg("-czf")
                    .arg(&archive)
                    .arg("-C")
                    .arg(temp.path())
                    .arg(ROOT)
                    .status()
                    .unwrap()
                    .success()
            );
            fs::read(&archive).unwrap()
        };
        let bytes = make_archive();
        let work = temp.path().join("stage");
        fs::create_dir(&work).unwrap();
        assert_eq!(unpack_binary(&bytes, &work).unwrap(), sample);

        let mut wrong = sample;
        wrong[4..8].copy_from_slice(&0x0100_0007u32.to_le_bytes());
        fs::write(root.join(BINARY_NAME), wrong).unwrap();
        let bytes = make_archive();
        let work = temp.path().join("wrong-arch");
        fs::create_dir(&work).unwrap();
        assert!(unpack_binary(&bytes, &work).is_err());

        fs::remove_file(root.join("LICENSE")).unwrap();
        let bytes = make_archive();
        let work = temp.path().join("missing-member");
        fs::create_dir(&work).unwrap();
        assert!(unpack_binary(&bytes, &work).is_err());
    }
}
