//! INI configuration used by `rsfx-tool` at pack time and re-read by the stub
//! from inside the (compressed/encrypted) archive at run time.
//!
//! ```ini
//! [app]
//! entry = test.exe
//! mode  = runtime        ; runtime | staticfile
//! args  =
//!
//! [crypto]
//! password = secret
//! prompt   = false
//! ```
//!
//! The parser is deliberately tolerant (comments, blank lines, quoted or bare
//! values, LF or CRLF, case-insensitive section/key names) because the config
//! is edited by hand.

use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LaunchMode {
    /// Decompress into memory and map the entry PE directly (no payload files
    /// are written to disk).
    Runtime,
    /// Extract the payload to a temporary directory and launch the entry from
    /// there.
    StaticFile,
}

impl LaunchMode {
    pub fn as_str(&self) -> &'static str {
        match self {
            LaunchMode::Runtime => "runtime",
            LaunchMode::StaticFile => "staticfile",
        }
    }

    pub fn parse(text: &str) -> Result<Self, String> {
        match text.trim().to_ascii_lowercase().as_str() {
            "runtime" | "memory" | "mem" | "memfile" => Ok(LaunchMode::Runtime),
            "staticfile" | "static" | "file" | "disk" | "temp" => Ok(LaunchMode::StaticFile),
            other => Err(format!(
                "invalid launch mode \"{other}\" (expected runtime or staticfile)"
            )),
        }
    }
}

impl fmt::Display for LaunchMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Default)]
pub struct Config {
    pub entry: String,
    pub mode: Option<LaunchMode>,
    pub args: String,
    pub password: String,
    pub prompt_password: bool,
    /// `[app] console`: show the console window (default false = hidden when
    /// the package owns its console window).
    pub console: Option<bool>,
}

impl Config {
    pub fn mode_or_default(&self) -> LaunchMode {
        self.mode.unwrap_or(LaunchMode::StaticFile)
    }
}

/// Trims ASCII whitespace (spaces, tabs, CR, LF).
pub fn trim_ascii(text: &str) -> &str {
    text.trim_matches(|c: char| c == ' ' || c == '\t' || c == '\r' || c == '\n')
}

/// Parses a quoted INI value starting at the opening quote; returns the value
/// and the rest of the line after the closing quote.
fn scan_quoted(line: &str, value: &mut String) -> Result<usize, String> {
    let mut chars = line.char_indices();
    let mut out = String::new();
    let mut first = true;
    while let Some((idx, ch)) = chars.next() {
        if first {
            first = false;
            if ch != '"' {
                return Err("expected '\"'".to_string());
            }
            continue;
        }
        match ch {
            '"' => {
                *value = out;
                return Ok(idx + 1);
            }
            '\\' => match chars.next() {
                Some((_, 'n')) => out.push('\n'),
                Some((_, 'r')) => out.push('\r'),
                Some((_, 't')) => out.push('\t'),
                Some((_, '\\')) => out.push('\\'),
                Some((_, '"')) => out.push('"'),
                Some((_, other)) => {
                    out.push('\\');
                    out.push(other);
                }
                None => return Err("unterminated escape in config value".to_string()),
            },
            other => out.push(other),
        }
    }
    Err("unterminated quoted string in config".to_string())
}

/// Strips an inline comment (` # ...` or ` ; ...`) from an unquoted value.
fn strip_inline_comment(raw: &str) -> &str {
    let bytes = raw.as_bytes();
    for i in 0..bytes.len() {
        if (bytes[i] == b'#' || bytes[i] == b';')
            && i > 0
            && (bytes[i - 1] == b' ' || bytes[i - 1] == b'\t')
        {
            return &raw[..i];
        }
    }
    raw
}

fn parse_value(raw: &str) -> Result<String, String> {
    let trimmed = trim_ascii(raw);
    if trimmed.starts_with('"') {
        let mut value = String::new();
        scan_quoted(trimmed, &mut value)?;
        Ok(value)
    } else {
        Ok(trim_ascii(strip_inline_comment(trimmed)).to_string())
    }
}

fn parse_bool(raw: &str) -> Result<bool, String> {
    match trim_ascii(raw).to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => Ok(true),
        "0" | "false" | "no" | "off" | "" => Ok(false),
        other => Err(format!("invalid boolean value \"{other}\"")),
    }
}

pub fn parse(text: &str) -> Result<Config, String> {
    let mut cfg = Config::default();
    let mut section = String::new();

    for raw_line in text.lines() {
        let line = trim_ascii(raw_line.trim_start_matches('\u{feff}'));
        if line.is_empty() || line.starts_with(';') || line.starts_with('#') {
            continue;
        }
        if let Some(rest) = line.strip_prefix('[') {
            let Some(close) = rest.find(']') else {
                return Err(format!("malformed section header: {line}"));
            };
            section = trim_ascii(&rest[..close]).to_ascii_lowercase();
            continue;
        }
        let Some(eq) = line.find('=') else {
            return Err(format!("malformed config line (missing '='): {line}"));
        };
        let key = trim_ascii(&line[..eq]).to_ascii_lowercase();
        let raw_value = &line[eq + 1..];
        match (section.as_str(), key.as_str()) {
            ("app", "entry") => cfg.entry = parse_value(raw_value)?,
            ("app", "mode") => cfg.mode = Some(LaunchMode::parse(&parse_value(raw_value)?)?),
            ("app", "args") => cfg.args = parse_value(raw_value)?,
            ("app", "console") | ("app", "show_console") => {
                cfg.console = Some(parse_bool(&parse_value(raw_value)?)?)
            }
            ("crypto", "password") => cfg.password = parse_value(raw_value)?,
            ("crypto", "prompt") | ("crypto", "prompt_password") => {
                cfg.prompt_password = parse_bool(&parse_value(raw_value)?)?
            }
            _ => { /* unknown keys are tolerated */ }
        }
    }

    if cfg.entry.trim().is_empty() {
        return Err("config has no entry program ([app] entry)".to_string());
    }
    Ok(cfg)
}

impl Config {
    /// Builds the full config text that rsfx-tool embeds in the archive.
    pub fn format(&self) -> String {
        let mut out = String::new();
        out.push_str("[app]\r\n");
        out.push_str(&format!("entry={}\r\n", quote_value(self.entry.trim())));
        out.push_str(&format!(
            "mode={}\r\n",
            self.mode_or_default().as_str()
        ));
        if !self.args.is_empty() {
            out.push_str(&format!("args={}\r\n", quote_value(&self.args)));
        }
        if let Some(console) = self.console {
            out.push_str(&format!("console={console}\r\n"));
        }
        out.push_str("\r\n[crypto]\r\n");
        if !self.password.is_empty() {
            out.push_str(&format!("password={}\r\n", quote_value(&self.password)));
            out.push_str(&format!("prompt={}\r\n", self.prompt_password));
        }
        out
    }
}

fn quote_value(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    for ch in value.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            other => out.push(other),
        }
    }
    out.push('"');
    out
}
