//! rsfx-tool - builds an rSFX self-extracting package.
//!
//!   rsfx-tool -c <config.ini> -dir <payload_dir> -o <output.exe>
//
// Output layout: `[stub exe][payload blob][trailer]`.
// The payload blob holds the compressed (and optionally AES-256-GCM encrypted)
// inner archive with config.ini + every file of the payload directory.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Instant;

mod icon;

use rsfx_common::config::{self, LaunchMode};
use rsfx_common::crypto;
use rsfx_common::format::{
    self, is_safe_relative_path, BlobHeader, Trailer, EXIT_INVALID_INPUT, EXIT_OK, EXIT_UNPACK_FAILED,
    FLAG_EMBED_PASSWORD, FLAG_ENCRYPTED,
};
use rsfx_common::{build_archive, compress, Archive};

const USAGE: &str = "\
rsfx-tool - payload packer for rSFX

Usage:
  rsfx-tool -c <config.ini> -dir <payload_dir> -o <output.exe> [options]

Required:
  -c, --config <file>    config.ini ([app] entry/mode/args, [crypto] password/prompt)
  -dir, --dir <path>     payload directory (recursively packed) or a single file
  -o, --output <exe>     output self-extracting executable (overwritten)

Options:
  --stub <exe>           rsfx stub to prepend (default: RSFX_STUB env, then rsfx.exe
                         next to rsfx-tool.exe)
  --gui                  use the Windows/GUI-subsystem stub rsfx-gui.exe (next to
                         rsfx-tool.exe): no console window is ever created, same
                         package format and runtime behaviour
  --icon <file.ico>      replace the output executable's icon with the given
                         Windows .ico file (all sizes in the file are embedded;
                         PNG-compressed 256x256 entries are supported)
  -p, --password <pw>    override [crypto] password from config.ini
  --prompt               override [crypto] prompt=true (do not store the password)
  --mode <runtime|staticfile>
                         override [app] mode from config.ini
  -q, --quiet            print errors only
  -h, --help             show this help
  -v, --version          show the version
";

struct Options {
    config: Option<PathBuf>,
    dir: Option<PathBuf>,
    output: Option<PathBuf>,
    stub: Option<PathBuf>,
    gui: bool,
    icon: Option<PathBuf>,
    password: Option<String>,
    prompt: bool,
    mode: Option<LaunchMode>,
    quiet: bool,
}

fn main() -> ExitCode {
    let started = Instant::now();
    let opts = match parse_args() {
        Ok(Some(o)) => o,
        Ok(None) => return ExitCode::from(EXIT_OK as u8),
        Err(msg) => {
            eprintln!("rsfx-tool: {msg}");
            return ExitCode::from(EXIT_INVALID_INPUT as u8);
        }
    };
    match build(&opts, started) {
        Ok(()) => ExitCode::from(EXIT_OK as u8),
        Err((code, msg)) => {
            eprintln!("rsfx-tool: {msg}");
            ExitCode::from(code as u8)
        }
    }
}

fn parse_args() -> Result<Option<Options>, String> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() {
        print!("{USAGE}");
        return Err("no arguments given".to_string());
    }
    let mut o = Options {
        config: None,
        dir: None,
        output: None,
        stub: None,
        gui: false,
        icon: None,
        password: None,
        prompt: false,
        mode: None,
        quiet: false,
    };
    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        let mut next = |name: &str| -> Result<String, String> {
            i += 1;
            args.get(i)
                .cloned()
                .ok_or_else(|| format!("{name} requires a value"))
        };
        match arg {
            "-h" | "--help" | "-?" => {
                print!("{USAGE}");
                return Ok(None);
            }
            "-v" | "--version" => {
                println!("rsfx-tool {}", format::VERSION);
                return Ok(None);
            }
            "-q" | "--quiet" => o.quiet = true,
            "--prompt" => o.prompt = true,
            "--gui" => o.gui = true,
            "-c" | "--config" => o.config = Some(PathBuf::from(next(arg)?)),
            "-dir" | "--dir" | "-d" => o.dir = Some(PathBuf::from(next(arg)?)),
            "-o" | "--output" => o.output = Some(PathBuf::from(next(arg)?)),
            "--stub" => o.stub = Some(PathBuf::from(next(arg)?)),
            "--icon" => o.icon = Some(PathBuf::from(next(arg)?)),
            "-p" | "--password" => o.password = Some(next(arg)?),
            "--mode" => o.mode = Some(LaunchMode::parse(&next(arg)?)?),
            other => {
                if let Some(v) = other.strip_prefix("--password=") {
                    o.password = Some(v.to_string());
                } else if let Some(v) = other.strip_prefix("--config=") {
                    o.config = Some(PathBuf::from(v));
                } else if let Some(v) = other.strip_prefix("--dir=") {
                    o.dir = Some(PathBuf::from(v));
                } else if let Some(v) = other.strip_prefix("--output=") {
                    o.output = Some(PathBuf::from(v));
                } else if let Some(v) = other.strip_prefix("--stub=") {
                    o.stub = Some(PathBuf::from(v));
                } else if let Some(v) = other.strip_prefix("--icon=") {
                    o.icon = Some(PathBuf::from(v));
                } else if let Some(v) = other.strip_prefix("--mode=") {
                    o.mode = Some(LaunchMode::parse(v)?);
                } else {
                    return Err(format!("unknown option {other}\n\n{USAGE}"));
                }
            }
        }
        i += 1;
    }
    Ok(Some(o))
}

fn clean_path(p: &Path) -> String {
    let s = p.display().to_string();
    s.strip_prefix(r"\\?\").unwrap_or(&s).to_string()
}

fn absolute(path: &Path) -> PathBuf {
    let joined = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir().unwrap_or_default().join(path)
    };
    // canonicalize the parent where possible without requiring the file to exist
    if let Ok(c) = joined.canonicalize() {
        return c;
    }
    if let (Some(parent), Some(name)) = (joined.parent(), joined.file_name()) {
        if let Ok(p) = parent.canonicalize() {
            return p.join(name);
        }
    }
    joined
}

fn find_stub(explicit: Option<&Path>, want_gui: bool) -> Result<PathBuf, String> {
    if let Some(p) = explicit {
        let p = absolute(p);
        if p.is_file() {
            return Ok(p);
        }
        return Err(format!("stub not found: {}", p.display()));
    }
    let exe = std::env::current_exe().map_err(|e| format!("cannot locate rsfx-tool.exe: {e}"))?;
    let exe_dir = exe.parent().map(|p| p.to_path_buf()).unwrap_or_default();
    if want_gui {
        let mut candidates = vec![exe_dir.join("rsfx-gui.exe")];
        if let Some(up) = exe_dir.parent() {
            candidates.push(up.join("rsfx-gui.exe"));
        }
        for c in &candidates {
            if c.is_file() {
                return Ok(c.clone());
            }
        }
        return Err(format!(
            "cannot find the GUI stub rsfx-gui.exe next to rsfx-tool.exe. Build the workspace \
             (`cargo build --release`) or pass --stub <path>"
        ));
    }
    if let Ok(env_stub) = std::env::var("RSFX_STUB") {
        if !env_stub.is_empty() {
            let p = absolute(Path::new(&env_stub));
            if p.is_file() {
                return Ok(p);
            }
            return Err(format!("RSFX_STUB points to a missing file: {}", p.display()));
        }
    }
    let mut candidates = vec![exe_dir.join("rsfx.exe"), exe_dir.join("rsfx-stub.exe")];
    if let Some(up) = exe_dir.parent() {
        candidates.push(up.join("rsfx.exe"));
    }
    for c in &candidates {
        if c.is_file() {
            return Ok(c.clone());
        }
    }
    Err(format!(
        "cannot find the rsfx stub (rsfx.exe). Build the workspace first \
         (`cargo build --release`) or pass --stub <path> / set RSFX_STUB"
    ))
}

fn validate_stub(stub: &Path) -> Result<(), String> {
    let data = fs::read(stub).map_err(|e| format!("cannot read stub {}: {e}", stub.display()))?;
    if data.len() < 0x40 || &data[0..2] != b"MZ" {
        return Err(format!("stub {} is not a PE executable", stub.display()));
    }
    Ok(())
}

fn check_runtime_entry(archive: &Archive, entry: &str) -> Result<(), String> {
    let file = archive
        .find_file(entry)
        .ok_or_else(|| format!("runtime mode entry is missing from payload: {entry}"))?;
    let data = &file.data;
    if data.len() < 0x100 || &data[0..2] != b"MZ" {
        return Err(format!(
            "runtime mode requires a PE executable as entry, but {entry} is not one \
             (use mode=staticfile for scripts/other files)"
        ));
    }
    let pe_off = u32::from_le_bytes(data[0x3c..0x40].try_into().unwrap()) as usize;
    if pe_off + 24 > data.len() || &data[pe_off..pe_off + 4] != b"PE\0\0" {
        return Err(format!("{entry} is not a valid PE file"));
    }
    let machine = u16::from_le_bytes(data[pe_off + 4..pe_off + 6].try_into().unwrap());
    if machine != 0x8664 {
        return Err(format!(
            "runtime mode supports x64 PE files only (machine 0x{machine:04x} in {entry})"
        ));
    }
    let chars = u16::from_le_bytes(data[pe_off + 22..pe_off + 24].try_into().unwrap());
    if chars & 0x2000 != 0 {
        return Err(format!("{entry} is a DLL, runtime mode needs an EXE"));
    }
    Ok(())
}

fn build(opts: &Options, started: Instant) -> Result<(), (i32, String)> {
    let fail = |code: i32, msg: String| (code, msg);
    let config_path = opts
        .config
        .as_ref()
        .ok_or_else(|| fail(EXIT_INVALID_INPUT, "missing -c <config.ini>".to_string()))?;
    let dir_path = opts
        .dir
        .as_ref()
        .ok_or_else(|| fail(EXIT_INVALID_INPUT, "missing -dir <payload_dir>".to_string()))?;
    let output_path = opts
        .output
        .as_ref()
        .ok_or_else(|| fail(EXIT_INVALID_INPUT, "missing -o <output.exe>".to_string()))?;

    let config_path = absolute(config_path);
    let dir_path = absolute(dir_path);
    let output_path = absolute(output_path);
    if opts.stub.is_some() && opts.gui {
        return Err(fail(
            EXIT_INVALID_INPUT,
            "--stub and --gui cannot be combined".to_string(),
        ));
    }
    let stub_path =
        find_stub(opts.stub.as_deref(), opts.gui).map_err(|e| fail(EXIT_INVALID_INPUT, e))?;
    validate_stub(&stub_path).map_err(|e| fail(EXIT_INVALID_INPUT, e))?;

    let config_text = fs::read_to_string(&config_path)
        .map_err(|e| fail(EXIT_INVALID_INPUT, format!("cannot read config {}: {e}", config_path.display())))?;
    // strip UTF-8 BOM if present
    let config_text = config_text.trim_start_matches('\u{feff}').to_string();
    let mut cfg = config::parse(&config_text).map_err(|e| fail(EXIT_INVALID_INPUT, format!("config: {e}")))?;
    if let Some(pw) = &opts.password {
        cfg.password = pw.clone();
    }
    if opts.prompt {
        cfg.prompt_password = true;
    }
    if let Some(mode) = opts.mode {
        cfg.mode = Some(mode);
    }
    if cfg.prompt_password && cfg.password.is_empty() {
        return Err(fail(
            EXIT_INVALID_INPUT,
            "prompt=true requires a password to be set in config.ini (or -p)".to_string(),
        ));
    }
    let entry = cfg.entry.trim().replace('\\', "/");
    if !is_safe_relative_path(&entry) {
        return Err(fail(
            EXIT_INVALID_INPUT,
            format!("entry must be a relative path inside the payload: {}", cfg.entry),
        ));
    }

    // Load and validate the icon up front so a bad icon fails before packing.
    let icon_images = match &opts.icon {
        Some(path) => {
            let p = absolute(path);
            let data = fs::read(&p).map_err(|e| {
                fail(
                    EXIT_INVALID_INPUT,
                    format!("cannot read icon {}: {e}", clean_path(&p)),
                )
            })?;
            let images = icon::parse_ico(&data).map_err(|e| {
                fail(
                    EXIT_INVALID_INPUT,
                    format!("invalid icon {}: {e}", clean_path(&p)),
                )
            })?;
            Some((p, images))
        }
        None => None,
    };

    if output_path == dir_path {
        return Err(fail(
            EXIT_INVALID_INPUT,
            "output and payload directory must differ".to_string(),
        ));
    }

    let archive = build_archive(&dir_path, &config_text, std::slice::from_ref(&output_path))
        .map_err(|e| fail(EXIT_UNPACK_FAILED, e))?;
    if !archive.has_path(&entry) || archive.find_file(&entry).is_none() {
        return Err(fail(
            EXIT_INVALID_INPUT,
            format!("no such entry program in the payload: {entry}"),
        ));
    }
    let mode = cfg.mode_or_default();
    if mode == LaunchMode::Runtime {
        check_runtime_entry(&archive, &entry).map_err(|e| fail(EXIT_INVALID_INPUT, e))?;
    }

    let raw = archive.serialize();
    let compressed = compress(&raw).map_err(|e| fail(EXIT_UNPACK_FAILED, e))?;

    let mut flags: u16 = 0;
    let mut salt = [0u8; crypto::SALT_LEN];
    let mut nonce = [0u8; crypto::NONCE_LEN];
    let mut key_check = [0u8; 32];
    let iterations = crypto::DEFAULT_ITERATIONS;
    let mut embedded_password = Vec::new();
    let stored: Vec<u8> = if cfg.password.is_empty() {
        compressed.clone()
    } else {
        crypto::random_bytes(&mut salt).map_err(|e| fail(EXIT_UNPACK_FAILED, e))?;
        let key = crypto::derive_key(&cfg.password, &salt, iterations);
        key_check = crypto::key_check(&key);
        let (ciphertext, n) = crypto::encrypt(&compressed, &key).map_err(|e| fail(EXIT_UNPACK_FAILED, e))?;
        nonce = n;
        flags |= FLAG_ENCRYPTED;
        if !cfg.prompt_password {
            flags |= FLAG_EMBED_PASSWORD;
            embedded_password = crypto::mask_password(cfg.password.as_bytes(), &salt);
        }
        ciphertext
    };

    let header = BlobHeader {
        version: 1,
        flags,
        iterations,
        salt,
        nonce,
        key_check,
        plain_size: raw.len() as u64,
        compressed_size: compressed.len() as u64,
        stored_size: stored.len() as u64,
        checksum: crypto::crc32(&raw),
        embedded_password,
    };

    let mut stub_data = fs::read(&stub_path)
        .map_err(|e| fail(EXIT_UNPACK_FAILED, format!("cannot read stub {}: {e}", stub_path.display())))?;
    if let Some((icon_path, images)) = &icon_images {
        stub_data = icon::apply_icon(&stub_data, images).map_err(|e| {
            fail(
                EXIT_UNPACK_FAILED,
                format!("cannot set icon from {}: {e}", clean_path(icon_path)),
            )
        })?;
    }
    let blob = header.encode();
    let blob_len = (blob.len() + stored.len()) as u64;
    let trailer = Trailer {
        version: 1,
        flags: 0,
        blob_offset: stub_data.len() as u64,
        blob_size: blob_len,
        reserved: 0,
    }
    .to_bytes();

    let out_parent = output_path.parent().unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(out_parent)
        .map_err(|e| fail(EXIT_UNPACK_FAILED, format!("cannot create {}: {e}", out_parent.display())))?;
    let mut out = Vec::with_capacity(stub_data.len() + blob.len() + stored.len() + trailer.len());
    out.extend_from_slice(&stub_data);
    out.extend_from_slice(&blob);
    out.extend_from_slice(&stored);
    out.extend_from_slice(&trailer);
    // write via a temp file next to the output and rename, so a failed run
    // never leaves a half-written exe behind
    let tmp_path = output_path.with_extension("rsfx.tmp");
    fs::write(&tmp_path, &out)
        .map_err(|e| fail(EXIT_UNPACK_FAILED, format!("cannot write {}: {e}", tmp_path.display())))?;
    fs::rename(&tmp_path, &output_path)
        .map_err(|e| fail(EXIT_UNPACK_FAILED, format!("cannot write {}: {e}", output_path.display())))?;

    if !opts.quiet {
        let seconds = started.elapsed().as_secs_f64();
        let crypto_note = match (cfg.password.is_empty(), cfg.prompt_password) {
            (true, _) => "none".to_string(),
            (false, false) => "AES-256-GCM (password embedded, masked)".to_string(),
            (false, true) => "AES-256-GCM (password prompted at runtime)".to_string(),
        };
        println!(
            "Created self-extracting program: {} (payload {}, {:.2} s)",
            clean_path(&output_path),
            human_size(stored.len() as u64),
            seconds
        );
        println!("  entry program: {entry}");
        println!("  launch mode:   {mode}");
        println!(
            "  stub:          {}",
            stub_path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default()
        );
        println!("  encryption:    {crypto_note}");
        if let Some((icon_path, images)) = &icon_images {
            let name = icon_path
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            println!(
                "  icon:          {name} ({} image{})",
                images.len(),
                if images.len() == 1 { "" } else { "s" }
            );
        }
        println!(
            "  sizes:         files raw {}, packed {}, exe {}",
            human_size(raw.len() as u64),
            human_size(blob.len() as u64 + stored.len() as u64),
            human_size(out.len() as u64)
        );
    }
    let _ = &cfg;
    Ok(())
}

fn human_size(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut value = bytes as f64;
    let mut unit = 0usize;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{bytes} B")
    } else {
        format!("{value:.1} {}", UNITS[unit])
    }
}
