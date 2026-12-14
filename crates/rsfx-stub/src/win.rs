//! Small Win32 helpers that std does not expose.

use std::io::Write;
use std::sync::atomic::{AtomicBool, AtomicIsize, Ordering};

/// True while the stub's own console window is hidden.
static CONSOLE_HIDDEN: AtomicBool = AtomicBool::new(false);
/// The window handle we actually hid (the console window itself, or the
/// hosting terminal window for ConPTY pseudo consoles).
static HIDDEN_HWND: AtomicIsize = AtomicIsize::new(0);

/// UTF-8 console output so non-ASCII paths/messages don't garble.
pub fn set_console_utf8() {
    unsafe {
        windows_sys::Win32::System::Console::SetConsoleOutputCP(65001);
    }
}

/// True when this process is the only one attached to its console, i.e. the
/// console window was created just for us (Explorer double-click, GUI parent)
/// rather than being the user's terminal (cmd.exe / PowerShell / Windows
/// Terminal). Only in that case is it safe to hide the window.
pub fn console_is_private() -> bool {
    let mut pids = [0u32; 4];
    let count = unsafe {
        windows_sys::Win32::System::Console::GetConsoleProcessList(
            pids.as_mut_ptr(),
            pids.len() as u32,
        )
    };
    count == 1
}

pub fn console_hidden() -> bool {
    CONSOLE_HIDDEN.load(Ordering::SeqCst)
}

unsafe fn window_class(hwnd: *mut std::ffi::c_void) -> String {
    use windows_sys::Win32::UI::WindowsAndMessaging::GetClassNameW;
    let mut buf = [0u16; 256];
    let len = GetClassNameW(hwnd, buf.as_mut_ptr(), buf.len() as i32);
    if len <= 0 {
        String::new()
    } else {
        String::from_utf16_lossy(&buf[..len as usize])
    }
}

/// Resolves the top-level window to hide/show for this process's console.
///
/// Classic conhost: `GetConsoleWindow()` is the visible console window itself.
/// Windows Terminal (ConPTY, the Windows 11 default): `GetConsoleWindow()`
/// returns a hidden "PseudoConsoleWindow" whose owner is the hosting terminal
/// window; the owner gets linked ~40 ms after process start, so wait briefly
/// for it before giving up.
unsafe fn resolve_console_window() -> *mut std::ffi::c_void {
    use windows_sys::Win32::System::Console::GetConsoleWindow;
    use windows_sys::Win32::UI::WindowsAndMessaging::{GetWindow, GW_OWNER};
    let hwnd = GetConsoleWindow();
    if hwnd.is_null() {
        return hwnd;
    }
    if window_class(hwnd) == "PseudoConsoleWindow" {
        for _ in 0..150 {
            let owner = GetWindow(hwnd, GW_OWNER);
            if !owner.is_null() {
                return owner;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
    }
    hwnd
}

/// Hides the console window owned by this process (no-op if there is none).
pub fn hide_console_window() {
    use windows_sys::Win32::UI::WindowsAndMessaging::{IsWindowVisible, ShowWindow, SW_HIDE};
    unsafe {
        let target = resolve_console_window();
        if target.is_null() {
            return;
        }
        ShowWindow(target, SW_HIDE);
        HIDDEN_HWND.store(target as isize, Ordering::SeqCst);
        CONSOLE_HIDDEN.store(true, Ordering::SeqCst);

        // Windows Terminal finishes presenting its window asynchronously right
        // after process start and re-shows it once shortly after our first
        // ShowWindow(SW_HIDE).  A short watchdog keeps it hidden during that
        // startup window without delaying the payload launch.
        let target_addr = target as usize;
        std::thread::spawn(move || {
            let hwnd = target_addr as *mut std::ffi::c_void;
            for _ in 0..40 {
                std::thread::sleep(std::time::Duration::from_millis(20));
                if !CONSOLE_HIDDEN.load(Ordering::SeqCst) {
                    break;
                }
                if IsWindowVisible(hwnd) != 0 {
                    ShowWindow(hwnd, SW_HIDE);
                }
            }
        });
    }
}

/// Shows the console window again (used by --console / console=true, the
/// password prompt, and error reporting while hidden).
pub fn show_console_window() {
    use windows_sys::Win32::UI::WindowsAndMessaging::{ShowWindow, SW_SHOW};
    unsafe {
        let mut hwnd = HIDDEN_HWND.swap(0, Ordering::SeqCst) as *mut std::ffi::c_void;
        if hwnd.is_null() {
            hwnd = resolve_console_window();
        }
        if !hwnd.is_null() {
            ShowWindow(hwnd, SW_SHOW);
        }
    }
    CONSOLE_HIDDEN.store(false, Ordering::SeqCst);
}

/// Shows a blocking error message box (used instead of stderr output when the
/// console window is hidden, because a transient console would vanish with the
/// process before the user could read it).
pub fn message_box_error(title: &str, message: &str) {
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        MessageBoxW, MB_ICONERROR, MB_OK, MB_SETFOREGROUND,
    };
    let title_w: Vec<u16> = title.encode_utf16().chain(std::iter::once(0)).collect();
    let message_w: Vec<u16> = message.encode_utf16().chain(std::iter::once(0)).collect();
    unsafe {
        MessageBoxW(
            std::ptr::null_mut(),
            message_w.as_ptr(),
            title_w.as_ptr(),
            MB_OK | MB_ICONERROR | MB_SETFOREGROUND,
        );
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
