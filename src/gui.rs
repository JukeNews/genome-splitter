use std::collections::HashMap;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

use crate::{update, validate_command};
use genome_splitter::{DEFAULT_MAX_CHUNK_BYTES, RunOptions, run};

static ALLOWED_DIRS: OnceLock<Mutex<Vec<PathBuf>>> = OnceLock::new();

fn allowed_dirs() -> &'static Mutex<Vec<PathBuf>> {
    ALLOWED_DIRS.get_or_init(|| Mutex::new(Vec::new()))
}

const INDEX_HTML: &str = include_str!("../gui/index.html");

#[derive(Debug, Deserialize)]
struct RunRequest {
    input: String,
    output: Option<String>,
    max_bytes: Option<usize>,
    write_extracts: Option<bool>,
}

#[derive(Debug, Deserialize)]
struct ValidateRequest {
    input: String,
    output: String,
    max_bytes: Option<usize>,
}

#[derive(Debug, Serialize)]
struct DefaultsResponse {
    version: &'static str,
    default_input: String,
    default_output_root: String,
    default_max_bytes: usize,
    has_demo_fixture: bool,
}

#[derive(Debug, Serialize)]
struct ChunkPreviewResponse {
    filename: String,
    size_bytes: usize,
    preview: String,
    truncated: bool,
}

pub fn serve_gui(port: u16, open_browser: bool) -> Result<()> {
    let addr = format!("127.0.0.1:{port}");
    let listener = TcpListener::bind(&addr)
        .with_context(|| format!("failed to bind GUI server on http://{addr}"))?;
    let url = format!("http://{addr}");
    println!("GENOME SPLITTER GUI listening at {url}");
    println!("Press Ctrl+C to stop.");
    if open_browser {
        open_in_browser(&url);
    }

    for stream in listener.incoming() {
        match stream {
            Ok(stream) => {
                if let Err(err) = handle_connection(stream) {
                    eprintln!("gui request error: {err}");
                }
            }
            Err(err) => eprintln!("gui accept error: {err}"),
        }
    }
    Ok(())
}

fn open_in_browser(url: &str) {
    #[cfg(target_os = "windows")]
    {
        let _ = std::process::Command::new("cmd")
            .args(["/C", "start", "", url])
            .spawn();
    }
    #[cfg(target_os = "macos")]
    {
        let _ = std::process::Command::new("open").arg(url).spawn();
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let _ = std::process::Command::new("xdg-open").arg(url).spawn();
    }
}

#[allow(clippy::too_many_lines)]
fn handle_connection(mut stream: TcpStream) -> Result<()> {
    let mut reader = BufReader::new(stream.try_clone()?);
    let mut request_line = String::new();
    if reader.read_line(&mut request_line)? == 0 {
        return Ok(());
    }
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let raw_target = parts.next().unwrap_or("/");

    let mut content_length: usize = 0;
    let mut host_header: Option<String> = None;
    let mut origin_header: Option<String> = None;
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line)? == 0 {
            break;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            break;
        }
        if let Some((k, v)) = trimmed.split_once(':') {
            if k.eq_ignore_ascii_case("content-length") {
                content_length = v.trim().parse().unwrap_or(0);
            } else if k.eq_ignore_ascii_case("host") {
                host_header = Some(v.trim().to_ascii_lowercase());
            } else if k.eq_ignore_ascii_case("origin") {
                origin_header = Some(v.trim().to_ascii_lowercase());
            }
        }
    }

    // Protect local GUI against DNS rebinding and cross-origin CSRF POSTs.
    if let Some(host) = host_header.as_deref()
        && !is_local_host(host)
    {
        write_error(
            &mut stream,
            "403 Forbidden",
            "non-local Host header rejected",
        )?;
        return Ok(());
    }
    if method == "POST"
        && let Some(origin) = origin_header.as_deref()
        && !is_local_origin(origin)
    {
        write_error(&mut stream, "403 Forbidden", "cross-origin POST rejected")?;
        return Ok(());
    }

    let mut body = vec![0u8; content_length.min(1024 * 1024)];
    if !body.is_empty() {
        reader.read_exact(&mut body)?;
    }

    let (path, query_str) = raw_target
        .split_once('?')
        .map_or((raw_target, ""), |(p, q)| (p, q));

    match (method, path) {
        ("GET", "/" | "/index.html") => {
            write_response(
                &mut stream,
                "200 OK",
                "text/html; charset=utf-8",
                INDEX_HTML.as_bytes(),
            )?;
        }
        ("GET", "/api/defaults") => {
            let demo_path = find_demo_fixture();
            let has_demo = demo_path.is_some();
            let default_input = demo_path.map_or_else(
                || "AncestryDNA_raw.txt".to_owned(),
                |p| {
                    let s = p.display().to_string();
                    s.strip_prefix(r"\\?\").unwrap_or(&s).to_owned()
                },
            );
            let output_root = std::env::temp_dir().join("genome-splitter-gui-runs");
            let resp = DefaultsResponse {
                version: env!("CARGO_PKG_VERSION"),
                default_input,
                default_output_root: output_root.display().to_string(),
                default_max_bytes: DEFAULT_MAX_CHUNK_BYTES,
                has_demo_fixture: has_demo,
            };
            write_json(&mut stream, "200 OK", &resp)?;
        }
        ("POST", "/api/run") => match handle_run(&body) {
            Ok(val) => write_json(&mut stream, "200 OK", &val)?,
            Err(err) => write_error(&mut stream, "400 Bad Request", &err.to_string())?,
        },
        ("POST", "/api/validate") => match handle_validate(&body) {
            Ok(val) => write_json(&mut stream, "200 OK", &val)?,
            Err(err) => write_error(&mut stream, "400 Bad Request", &err.to_string())?,
        },
        ("GET", "/api/chunk") => {
            let params = parse_query(query_str);
            match handle_chunk_preview(&params) {
                Ok(resp) => write_json(&mut stream, "200 OK", &resp)?,
                Err(err) => write_error(&mut stream, "400 Bad Request", &err.to_string())?,
            }
        }
        ("GET", "/api/update/check") => match update::check_for_update() {
            Ok(resp) => write_json(&mut stream, "200 OK", &resp)?,
            Err(err) => write_error(&mut stream, "502 Bad Gateway", &err.to_string())?,
        },
        #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
        ("POST", "/api/update/apply") => {
            write_error(
                &mut stream,
                "405 Method Not Allowed",
                "macOS updates require the explicit terminal command: genome-splitter update",
            )?;
        }
        #[cfg(not(all(target_os = "macos", target_arch = "aarch64")))]
        ("POST", "/api/update/apply") => match update::apply_update() {
            Ok(resp) => write_json(&mut stream, "200 OK", &resp)?,
            Err(err) => write_error(&mut stream, "500 Internal Server Error", &err.to_string())?,
        },
        _ => {
            write_error(&mut stream, "404 Not Found", "endpoint not found")?;
        }
    }
    Ok(())
}

fn find_demo_fixture() -> Option<PathBuf> {
    let candidates = [
        PathBuf::from("fixtures/synthetic_demo.txt"),
        PathBuf::from("fixtures/synthetic_raw.txt"),
    ];
    for c in candidates {
        if c.is_file() {
            return Some(fs::canonicalize(&c).unwrap_or(c));
        }
    }
    None
}

fn handle_run(body: &[u8]) -> Result<serde_json::Value> {
    let req: RunRequest = serde_json::from_slice(body).context("invalid JSON request body")?;
    let input = PathBuf::from(req.input.trim());
    if !input.is_file() {
        anyhow::bail!("input file not found: {}", input.display());
    }
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis());
    let output_dir = match req.output.as_deref().map(str::trim) {
        Some(s) if !s.is_empty() => {
            let base = PathBuf::from(s);
            if base.exists()
                && fs::read_dir(&base)
                    .ok()
                    .and_then(|mut it| it.next())
                    .is_some()
            {
                base.join(format!("run_{stamp}"))
            } else {
                base
            }
        }
        _ => std::env::temp_dir()
            .join("genome-splitter-gui-runs")
            .join(format!("run_{stamp}")),
    };

    let max_chunk_bytes = req.max_bytes.unwrap_or(DEFAULT_MAX_CHUNK_BYTES);
    let write_extracts = req.write_extracts.unwrap_or(true);

    let summary = run(&RunOptions {
        input: input.clone(),
        output_dir: output_dir.clone(),
        max_chunk_bytes,
        write_extracts,
    })?;

    if let Ok(canon) = fs::canonicalize(&output_dir)
        && let Ok(mut guard) = allowed_dirs().lock()
        && !guard.contains(&canon)
    {
        guard.push(canon);
    }

    let manifest_text = fs::read_to_string(output_dir.join("genome_manifest.json"))
        .context("failed to read generated genome_manifest.json")?;
    let manifest: serde_json::Value = serde_json::from_str(&manifest_text)?;

    let summary_md =
        fs::read_to_string(output_dir.join("genome_summary_stats.md")).unwrap_or_default();

    Ok(serde_json::json!({
        "ok": true,
        "output_dir": output_dir.display().to_string(),
        "summary": summary,
        "manifest": manifest,
        "summary_md": summary_md,
    }))
}

fn handle_validate(body: &[u8]) -> Result<serde_json::Value> {
    let req: ValidateRequest = serde_json::from_slice(body).context("invalid JSON request")?;
    let input = Path::new(req.input.trim());
    let output = Path::new(req.output.trim());
    let max_bytes = req.max_bytes.unwrap_or(DEFAULT_MAX_CHUNK_BYTES);
    validate_command(input, output, max_bytes)?;
    Ok(serde_json::json!({
        "ok": true,
        "message": "Integrity verified: zero dropped or duplicated SNP rows, all BLAKE3 digests match."
    }))
}

fn handle_chunk_preview(params: &HashMap<String, String>) -> Result<ChunkPreviewResponse> {
    let dir = params.get("dir").context("missing dir parameter")?;
    let file = params.get("file").context("missing file parameter")?;
    if file.contains('/') || file.contains('\\') || file.contains("..") || file.is_empty() {
        anyhow::bail!("invalid filename");
    }
    let canon_dir =
        fs::canonicalize(dir).with_context(|| format!("invalid output directory: {dir}"))?;
    let is_allowed = allowed_dirs()
        .lock()
        .is_ok_and(|dirs| dirs.contains(&canon_dir));
    if !is_allowed {
        anyhow::bail!("preview directory is not owned by this GUI session");
    }
    let path = canon_dir.join(file);
    let bytes = fs::read(&path).with_context(|| format!("failed to read {file}"))?;
    let size_bytes = bytes.len();
    let max_preview = 16 * 1024;
    let truncated = size_bytes > max_preview;
    let slice = if truncated {
        &bytes[..max_preview]
    } else {
        &bytes[..]
    };
    let preview = String::from_utf8_lossy(slice).into_owned();
    Ok(ChunkPreviewResponse {
        filename: file.clone(),
        size_bytes,
        preview,
        truncated,
    })
}

fn parse_query(q: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for pair in q.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            map.insert(percent_decode(k), percent_decode(v));
        }
    }
    map
}

fn percent_decode(input: &str) -> String {
    let mut out = Vec::with_capacity(input.len());
    let bytes = input.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(hex) = std::str::from_utf8(&bytes[i + 1..i + 3])
                && let Ok(val) = u8::from_str_radix(hex, 16)
            {
                out.push(val);
                i += 3;
                continue;
            }
        } else if bytes[i] == b'+' {
            out.push(b' ');
            i += 1;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn is_local_host(host: &str) -> bool {
    let bare = host.split(':').next().unwrap_or(host);
    bare == "127.0.0.1" || bare == "localhost"
}

fn is_local_origin(origin: &str) -> bool {
    origin.starts_with("http://127.0.0.1") || origin.starts_with("http://localhost")
}

fn write_json<T: Serialize>(stream: &mut TcpStream, status: &str, value: &T) -> Result<()> {
    let payload = serde_json::to_vec(value)?;
    write_response(stream, status, "application/json; charset=utf-8", &payload)
}

fn write_error(stream: &mut TcpStream, status: &str, message: &str) -> Result<()> {
    let payload = serde_json::to_vec(&serde_json::json!({ "ok": false, "error": message }))?;
    write_response(stream, status, "application/json; charset=utf-8", &payload)
}

fn write_response(
    stream: &mut TcpStream,
    status: &str,
    content_type: &str,
    body: &[u8],
) -> Result<()> {
    let header = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(header.as_bytes())?;
    stream.write_all(body)?;
    stream.flush()?;
    Ok(())
}
