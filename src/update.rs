use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};

const REPO_API_LATEST: &str =
    "https://api.github.com/repos/JukeNews/genome-splitter/releases/latest";

const ALLOWED_DOWNLOAD_PREFIXES: &[&str] = &[
    "https://github.com/JukeNews/genome-splitter/releases/",
    "https://github.com/Tralalerotralala-png/genome-splitter/releases/",
    "https://objects.githubusercontent.com/",
    "https://release-assets.githubusercontent.com/",
];

fn platform_asset_for(os: &str, arch: &str) -> &'static str {
    match (os, arch) {
        ("windows", "x86_64") => "genome-splitter-windows-x86_64.zip",
        ("linux", "x86_64") => "genome-splitter-linux-x86_64.tar.gz",
        ("linux", "aarch64") => "genome-splitter-linux-aarch64.tar.gz",
        ("macos", "aarch64") => "genome-splitter-macos-aarch64.tar.gz",
        ("macos", "x86_64") => "genome-splitter-macos-x86_64.tar.gz",
        _ => "",
    }
}

fn platform_asset() -> &'static str {
    platform_asset_for(std::env::consts::OS, std::env::consts::ARCH)
}

#[cfg(target_os = "windows")]
const BINARY_NAME: &str = "genome-splitter.exe";
#[cfg(not(target_os = "windows"))]
const BINARY_NAME: &str = "genome-splitter";

#[derive(Debug, Deserialize)]
struct ReleaseInfo {
    tag_name: String,
    #[serde(default)]
    html_url: String,
    #[serde(default)]
    assets: Vec<ReleaseAsset>,
}

#[derive(Debug, Deserialize)]
struct ReleaseAsset {
    name: String,
    browser_download_url: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct UpdateCheck {
    pub current_version: String,
    pub latest_version: String,
    pub latest_tag: String,
    pub update_available: bool,
    pub release_url: String,
    pub asset_name: String,
    pub asset_url: Option<String>,
    pub checksums_url: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct UpdateResult {
    pub updated: bool,
    pub previous_version: String,
    pub new_version: String,
    pub executable_path: String,
    pub message: String,
}

pub fn check_for_update() -> Result<UpdateCheck> {
    let raw = curl_bytes(REPO_API_LATEST)?;
    let info: ReleaseInfo =
        serde_json::from_slice(&raw).context("failed to parse GitHub latest release JSON")?;
    let current_version = env!("CARGO_PKG_VERSION").to_owned();
    let latest_version = normalize_version(&info.tag_name).to_owned();
    let update_available = is_newer(&latest_version, &current_version);
    let asset_name = platform_asset();
    let asset_url = if asset_name.is_empty() {
        None
    } else {
        info.assets
            .iter()
            .find(|a| a.name == asset_name)
            .map(|a| a.browser_download_url.clone())
    };
    let checksums_url = info
        .assets
        .iter()
        .find(|a| a.name == "SHA256SUMS.txt")
        .map(|a| a.browser_download_url.clone());

    Ok(UpdateCheck {
        current_version,
        latest_version,
        latest_tag: info.tag_name,
        update_available,
        release_url: info.html_url,
        asset_name: asset_name.to_owned(),
        asset_url,
        checksums_url,
    })
}

pub fn apply_update() -> Result<UpdateResult> {
    let check = check_for_update()?;
    let asset_name = platform_asset();
    let current_exe = std::env::current_exe().context("could not locate current executable")?;
    if !check.update_available {
        return Ok(UpdateResult {
            updated: false,
            previous_version: check.current_version.clone(),
            new_version: check.current_version,
            executable_path: current_exe.display().to_string(),
            message: "Already on the latest release.".to_owned(),
        });
    }
    let asset_url = check
        .asset_url
        .as_deref()
        .with_context(|| format!("release {} has no asset for {asset_name}", check.latest_tag))?;
    let checksums_url = check
        .checksums_url
        .as_deref()
        .with_context(|| format!("release {} is missing SHA256SUMS.txt", check.latest_tag))?;

    validate_download_url(asset_url)?;
    validate_download_url(checksums_url)?;

    let sums_bytes = curl_bytes(checksums_url)?;
    let sums_text = String::from_utf8(sums_bytes).context("SHA256SUMS.txt is not valid UTF-8")?;
    let expected_sha256 = find_checksum(&sums_text, asset_name)
        .with_context(|| format!("no SHA-256 entry for {asset_name} in SHA256SUMS.txt"))?;

    let archive_bytes = curl_bytes(asset_url)?;
    let actual_sha256 = sha256_hex(&archive_bytes);
    if !actual_sha256.eq_ignore_ascii_case(&expected_sha256) {
        bail!(
            "SHA-256 verification failed for {asset_name}: expected {expected_sha256}, got {actual_sha256}"
        );
    }

    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_millis());
    let work_dir = std::env::temp_dir().join(format!("genome-splitter-update-{stamp}"));
    fs::create_dir_all(&work_dir)?;
    let result = (|| -> Result<UpdateResult> {
        let archive_path = work_dir.join(asset_name);
        fs::write(&archive_path, &archive_bytes)?;
        extract_archive(&archive_path, &work_dir)?;
        let staged_bin = find_binary(&work_dir, BINARY_NAME)
            .with_context(|| format!("downloaded archive did not contain {BINARY_NAME}"))?;
        replace_executable(&current_exe, &staged_bin)?;
        Ok(UpdateResult {
            updated: true,
            previous_version: check.current_version,
            new_version: check.latest_version,
            executable_path: current_exe.display().to_string(),
            message: format!(
                "Updated to {}. Restart genome-splitter to use the new version.",
                check.latest_tag
            ),
        })
    })();
    let _ = fs::remove_dir_all(&work_dir);
    result
}

pub fn cleanup_old_binary() {
    if let Ok(exe) = std::env::current_exe() {
        let old = old_backup_path(&exe);
        if old.is_file() {
            let _ = fs::remove_file(old);
        }
    }
}

fn old_backup_path(exe: &Path) -> PathBuf {
    let mut name = exe.file_name().unwrap_or_default().to_os_string();
    name.push(".old");
    exe.with_file_name(name)
}

fn staged_target_path(exe: &Path) -> PathBuf {
    let mut name = exe.file_name().unwrap_or_default().to_os_string();
    name.push(".new");
    exe.with_file_name(name)
}

fn replace_executable(current_exe: &Path, new_binary: &Path) -> Result<()> {
    let staged = staged_target_path(current_exe);
    fs::copy(new_binary, &staged).context("failed to stage updated binary")?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut perms = fs::metadata(&staged)?.permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&staged, perms)?;
        fs::rename(&staged, current_exe).context("failed to atomically replace executable")?;
    }

    #[cfg(windows)]
    {
        let backup = old_backup_path(current_exe);
        if backup.exists() {
            let _ = fs::remove_file(&backup);
        }
        fs::rename(current_exe, &backup)
            .context("failed to move running executable aside for update")?;
        if let Err(err) = fs::rename(&staged, current_exe) {
            let _ = fs::rename(&backup, current_exe);
            return Err(err).context("failed to place updated executable; rolled back");
        }
    }

    Ok(())
}

fn extract_archive(archive: &Path, dest: &Path) -> Result<()> {
    #[cfg(target_os = "windows")]
    let status = Command::new("tar")
        .arg("-xf")
        .arg(archive)
        .arg("-C")
        .arg(dest)
        .status()
        .context("failed to run tar to extract update zip")?;
    #[cfg(not(target_os = "windows"))]
    let status = Command::new("tar")
        .arg("-xzf")
        .arg(archive)
        .arg("-C")
        .arg(dest)
        .status()
        .context("failed to run tar to extract update archive")?;

    if !status.success() {
        bail!("archive extraction failed with status {status}");
    }
    Ok(())
}

fn find_binary(root: &Path, target_name: &str) -> Option<PathBuf> {
    for entry in fs::read_dir(root).ok()?.flatten() {
        let path = entry.path();
        if path.is_file()
            && path
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.eq_ignore_ascii_case(target_name))
        {
            return Some(path);
        }
        if path.is_dir()
            && let Some(found) = find_binary(&path, target_name)
        {
            return Some(found);
        }
    }
    None
}

fn curl_bytes(url: &str) -> Result<Vec<u8>> {
    let output = Command::new("curl")
        .args([
            "-fsSL",
            "--proto",
            "=https",
            "--tlsv1.2",
            "-H",
            "User-Agent: genome-splitter-updater",
            "-H",
            "Accept: application/vnd.github+json",
            url,
        ])
        .output()
        .context("failed to invoke system curl for update check")?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        bail!("update download failed: {}", stderr.trim());
    }
    Ok(output.stdout)
}

fn validate_download_url(url: &str) -> Result<()> {
    if !url.starts_with("https://") {
        bail!("refusing non-HTTPS update URL");
    }
    if ALLOWED_DOWNLOAD_PREFIXES
        .iter()
        .any(|prefix| url.starts_with(prefix))
    {
        return Ok(());
    }
    bail!("refusing update URL from untrusted host: {url}");
}

fn find_checksum(contents: &str, filename: &str) -> Option<String> {
    for line in contents.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        let hash = parts.next()?;
        let name = parts.next()?.trim_start_matches('*');
        if name == filename && hash.len() == 64 && hash.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Some(hash.to_ascii_lowercase());
        }
    }
    None
}

fn normalize_version(tag: &str) -> &str {
    tag.trim().strip_prefix('v').unwrap_or(tag.trim())
}

fn parse_semver(version: &str) -> Option<(u64, u64, u64)> {
    let core = normalize_version(version)
        .split(['-', '+'])
        .next()
        .unwrap_or("");
    let mut parts = core.split('.');
    let major = parts.next()?.parse().ok()?;
    let minor = parts.next()?.parse().ok()?;
    let patch = parts.next()?.parse().ok()?;
    if parts.next().is_some() {
        return None;
    }
    Some((major, minor, patch))
}

fn is_newer(candidate: &str, current: &str) -> bool {
    match (parse_semver(candidate), parse_semver(current)) {
        (Some(c), Some(cur)) => c > cur,
        _ => false,
    }
}

/// Pure-Rust FIPS 180-4 SHA-256 digest (hex lowercase) so updates require zero extra crates.
#[allow(clippy::unreadable_literal, clippy::many_single_char_names)]
fn sha256_hex(data: &[u8]) -> String {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = Vec::with_capacity((data.len() + 9).next_multiple_of(64));
    padded.extend_from_slice(data);
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    for block in padded.as_chunks::<64>().0 {
        let mut w = [0u32; 64];
        for (i, slot) in w.iter_mut().take(16).enumerate() {
            let start = i * 4;
            *slot = u32::from_be_bytes([
                block[start],
                block[start + 1],
                block[start + 2],
                block[start + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    let mut out = String::with_capacity(64);
    for word in h {
        use std::fmt::Write as _;
        let _ = write!(out, "{word:08x}");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn semver_comparison_works() {
        assert!(is_newer("v0.2.0", "0.1.2"));
        assert!(is_newer("0.1.3", "0.1.2"));
        assert!(!is_newer("0.1.2", "0.1.2"));
        assert!(!is_newer("0.1.1", "0.2.0"));
        assert!(!is_newer("invalid", "0.2.0"));
    }

    #[test]
    fn sha256_matches_fips_vectors() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn parses_sha256sums_lines() {
        let txt = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef  genome-splitter-windows-x86_64.zip\n\
                   fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210 *genome-splitter-linux-x86_64.tar.gz\n";
        assert_eq!(
            find_checksum(txt, "genome-splitter-windows-x86_64.zip").as_deref(),
            Some("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
        );
        assert_eq!(
            find_checksum(txt, "genome-splitter-linux-x86_64.tar.gz").as_deref(),
            Some("fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210")
        );
        assert!(find_checksum(txt, "missing.zip").is_none());
    }

    #[test]
    fn platform_asset_mapping_covers_release_targets() {
        assert_eq!(
            platform_asset_for("windows", "x86_64"),
            "genome-splitter-windows-x86_64.zip"
        );
        assert_eq!(
            platform_asset_for("linux", "x86_64"),
            "genome-splitter-linux-x86_64.tar.gz"
        );
        assert_eq!(
            platform_asset_for("linux", "aarch64"),
            "genome-splitter-linux-aarch64.tar.gz"
        );
        assert_eq!(
            platform_asset_for("macos", "aarch64"),
            "genome-splitter-macos-aarch64.tar.gz"
        );
        assert_eq!(
            platform_asset_for("macos", "x86_64"),
            "genome-splitter-macos-x86_64.tar.gz"
        );
        assert_eq!(platform_asset_for("freebsd", "x86_64"), "");
    }

    #[test]
    fn rejects_untrusted_download_urls() {
        assert!(validate_download_url("http://github.com/evil").is_err());
        assert!(validate_download_url("https://evil.example/payload.zip").is_err());
        assert!(
            validate_download_url(
                "https://github.com/Tralalerotralala-png/genome-splitter/releases/download/v0.2.0/genome-splitter-windows-x86_64.zip"
            )
            .is_ok()
        );
    }
}
