//! Small Win32 helpers that std does not expose.

use std::io::Write;

/// UTF-8 console output so non-ASCII paths/messages don't garble.
pub fn set_console_utf8() {
    unsafe {
        windows_sys::Win32::System::Console::SetConsoleOutputCP(65001);
    }
}

/// Prompts on stderr without echoing, reads one line from stdin.
pub fn prompt_password() -> Result<String, String> {
    use windows_sys::Win32::System::Console::{
        GetConsoleMode, GetStdHandle, SetConsoleMode, ENABLE_ECHO_INPUT, STD_INPUT_HANDLE,
    };
    let handle = unsafe { GetStdHandle(STD_INPUT_HANDLE) };
    let mut mode: u32 = 0;
    let is_console = unsafe { GetConsoleMode(handle, &mut mode) } != 0;
    eprint!("Password: ");
    let _ = std::io::stderr().flush();
    if is_console {
        unsafe {
            SetConsoleMode(handle, mode & !ENABLE_ECHO_INPUT);
        }
    }
    let mut line = String::new();
    let res = std::io::stdin().read_line(&mut line);
    if is_console {
        unsafe {
            SetConsoleMode(handle, mode);
        }
        eprintln!();
    }
    res.map_err(|e| format!("cannot read password: {e}"))?;
    while line.ends_with('\n') || line.ends_with('\r') {
        line.pop();
    }
    Ok(line)
}

/// Quotes one argument following the MSVC/CommandLineToArgvW rules.
pub fn quote_arg(arg: &str) -> String {
    if !arg.is_empty() && !arg.contains([' ', '\t', '\n', '\u{0b}', '"']) {
        return arg.to_string();
    }
    let mut out = String::with_capacity(arg.len() + 2);
    out.push('"');
    let mut backslashes = 0usize;
    for ch in arg.chars() {
        match ch {
            '\\' => backslashes += 1,
            '"' => {
                out.push_str(&"\\".repeat(backslashes * 2 + 1));
                out.push('"');
                backslashes = 0;
            }
            other => {
                if backslashes > 0 {
                    out.push_str(&"\\".repeat(backslashes));
                    backslashes = 0;
                }
                out.push(other);
            }
        }
    }
    if backslashes > 0 {
        out.push_str(&"\\".repeat(backslashes * 2));
    }
    out.push('"');
    out
}
