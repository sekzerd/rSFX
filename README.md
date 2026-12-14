# rSFX

[English](README.md) · [简体中文](README-zh.md)

rSFX is a self-extracting launcher for Windows x64: a payload directory is compressed
(optionally encrypted) and appended to the `rsfx` stub executable, producing a single
self-extracting program. At run time the stub reads the package from its own tail and
supports two launch modes:

- `mode=runtime`: decompresses the payload into memory, **maps the entry PE manually
  and boots it from memory** - no payload file is written to disk;
- `mode=staticfile`: extracts the payload to `%TEMP%\rSFX-<random>`, starts the entry
  program and removes the directory after a successful run.

Key features:

1. **config.ini is integrated into the compressed tail**: the original `config.ini`
   text is stored inside the inner archive together with every payload file and
   compressed (and, when enabled, AES-256-GCM encrypted) as one stream; there is no
   plaintext INI block.
2. **Encryption/decryption**: authenticated AES-256-GCM with a PBKDF2-HMAC-SHA256 key
   (200,000 iterations, random salt). The password can be embedded in the package
   (XOR-masked with the per-package salt, decrypted automatically) or entered at run
   time (also `-p` / `RSFX_PASSWORD`).
3. **In-memory boot** (`mode=runtime`): see below.
4. A fixed 40-byte trailer at EOF makes locating the payload a single read of the last
   40 bytes; the header also carries a CRC32 over the decompressed archive so even
   unencrypted packages reject corruption/tampering.

Windows x64 only (the stubs and their runtime loader handle PE32+ x64 EXEs only).

Two stub executables are built from the same runtime code:

| Stub | Subsystem | Console window ("black box") |
| --- | --- | --- |
| `rsfx.exe` | `CONSOLE` | Hides its window by default when the package owns the console; a console shared with a terminal is never hidden. Full CLI/interactive-password support. |
| `rsfx-gui.exe` | `WINDOWS` (GUI) | Windows never allocates a console for it at all — no black box, no flash, even before `main` runs. Select it with `rsfx-tool --gui`. |

Packages made with either stub share the same format and launch semantics.

## Components

| Component | Role | Output |
| --- | --- | --- |
| `crates/rsfx-tool` | Packer CLI: directory → archive → deflate → optional encrypt → append to stub | `target/release/rsfx-tool.exe` |
| `crates/rsfx-stub` | Self-extracting stub library + two binaries: console stub and GUI-subsystem stub | `target/release/rsfx.exe`, `target/release/rsfx-gui.exe` |
| `crates/rsfx-common` | Container format, INI config parser, archive builder/parser, AES-GCM/PBKDF2, CRC32 | library |

Third-party crates: `flate2` (miniz_oxide, pure-Rust DEFLATE), `aes-gcm`, `pbkdf2`, `sha2`,
`getrandom`, `windows-sys` (stub only). `.cargo/config.toml` enables `+crt-static` for
the MSVC target, so outputs do not depend on `VCRUNTIME140.dll`.

## Build

```bash
cd E:\Code\RS\rSFX
cargo build --release
```

Outputs land in `target/release/`: `rsfx-tool.exe` (packer), `rsfx.exe` (console stub)
and `rsfx-gui.exe` (Windows/GUI-subsystem stub). The packer looks for stubs next to
itself, or use `--stub` / the `RSFX_STUB` environment variable.

## Packaging

```
rsfx-tool -c <config.ini> -dir <payload_dir> -o <output.exe>
```

Example - pack the `payload` directory and `config.ini` into `test.exe`:

```bash
rsfx-tool -c config.ini -dir ./payload -o test.exe
```

| Option | Description |
| --- | --- |
| `-c, --config <file>` | Config file path (required) |
| `-dir, --dir, -d <path>` | Directory to pack (recursive, relative paths kept) or a single file |
| `-o, --output <exe>` | Output self-extracting executable (overwritten) |
| `--stub <exe>` | rsfx stub to prepend (default: `RSFX_STUB` → sibling `rsfx.exe`) |
| `--gui` | Use the Windows/GUI-subsystem stub `rsfx-gui.exe` (sibling of `rsfx-tool.exe`); cannot be combined with `--stub` |
| `--icon <file.ico>` | Replace the output executable's icon with a Windows `.ico` file (all images in the file are embedded; PNG-compressed 256×256 entries work) |
| `-p, --password <pw>` | Override `[crypto] password` from the config |
| `--prompt` | Override to `prompt=true` (password not stored in the package) |
| `--mode <runtime\|staticfile>` | Override `[app] mode` |
| `-q, --quiet` | Print errors only |
| `-h, --help` / `-v, --version` | Help / version |

Custom icon: pass `--icon app.ico` to embed the icon into the produced executable.
The stub's `RT_GROUP_ICON` / `RT_ICON` resources are rewritten before the payload is
appended, so Explorer and shortcuts show the chosen icon for both the console and the
GUI stub; the package format and runtime behaviour are unchanged.

Pack-time validation: `entry` must be a safe relative path inside the payload and must
exist; `runtime` mode requires the entry to be an x64 EXE (not a DLL or script);
`prompt=true` requires a password; output and payload directory must differ (if the
output is written inside the payload directory it is excluded from the archive).

## config.ini

```ini
[app]
entry = app.exe          ; entry program relative to the payload root (app.exe, bin/app.exe)
mode  = runtime          ; runtime | staticfile (default: staticfile)
args  =                  ; extra command-line arguments for the entry (raw text)
console = false          ; true = keep the stub console window visible (default: hidden)

[crypto]
password =               ; empty = no encryption; non-empty = AES-256-GCM encryption
prompt   = false         ; true = prompt at run time (-p / RSFX_PASSWORD); not stored in the package
```

- The parser is tolerant: section/key names are case-insensitive, full-line `;`/`#`
  comments, LF or CRLF, values may be quoted (`\"`, `\\`, `\n`, ... escapes).
  Unquoted values accept trailing ` # comment` / ` ; comment`.
- A value starting with `"` is parsed as a quoted string, so
  `args = "\"quoted arg\" plain"` appends `"quoted arg" plain` to the command line.
- `console` controls the stub's console window: default `false` hides it, `true`
  keeps it visible. See "Console window" under stub runtime.
- Unencrypted packages are still protected by the CRC32 integrity check; with encryption
  the GCM tag authenticates the ciphertext.

## Container format

```
┌──────────────┬───────────────────────────────┬──────────────────────┐
│ rsfx.exe     │ payload blob                  │ trailer (40 bytes)    │
└──────────────┴───────────────────────────────┴──────────────────────┘
```

- **Trailer** (very end of the file, little-endian): `"RSFXTR01"` (8) + version u32 +
  flags u32 + blob_offset u64 + blob_size u64 + reserved u64. The stub only reads the
  last 40 bytes, so the magic in the stub's own `.rdata` can never match by accident,
  and it verifies `blob_offset + blob_size + 40 == file_size`.
- **Payload blob header** (plaintext, 108 fixed bytes + optional masked password bytes):
  `"RSFXBL01"` + version u16 + flags u16 (bit0 encrypted, bit1 embedded password) +
  iterations u32 + salt[16] + nonce[12] + key_check[32] (SHA-256 of the key) +
  plain_size u64 + compressed_size u64 + stored_size u64 + checksum u32 (CRC32 of the
  decompressed archive) + pw_len u16 + reserved u16 + masked_password[pw_len].
- **Payload body**: raw DEFLATE stream of the inner archive; when encrypted, AES-256-GCM
  ciphertext with the 16-byte tag appended.
- **Inner archive** (after decompression): `"RSFXAR01"` + config text (the original
  `config.ini`) + entry table (files/directories, UTF-8 names, `/` separators) with all
  file contents inlined.

Decryption pipeline: `password` → PBKDF2-HMAC-SHA256(salt, iterations) → 32-byte key;
compare `key_check` first (wrong password is reported immediately), then AES-256-GCM
decrypt → size check → DEFLATE inflate (output capped at header `plain_size`) → CRC32
check → parse archive and embedded config.

## Stub runtime

```
<package>.exe [-q] [--keep] [-p <pw>] [--console] [-- forwarded args...]
```

| Option | Description |
| --- | --- |
| `-q, --quiet, --silent` | Print errors only |
| `--keep` | Keep the extraction directory after a successful staticfile run |
| `-p, --password <pw>` | Password for prompt-mode packages (or `RSFX_PASSWORD`; otherwise an interactive prompt, up to 3 tries) |
| `--console` | Keep/show the console window (overrides the default and `console = false`) |
| `--no-console` | Force the console window hidden (overrides `console = true`) |
| `--` | Everything after it is forwarded verbatim to the entry; unknown args not starting with `-` are forwarded too |

The entry command line is `<entry>` + `config.args` + forwarded args. Staticfile mode
uses the real extracted path as argv[0]; runtime mode uses the relative entry name
(e.g. `app.exe`).

### Console window

By default the stub hides its own console window (the "black box"):

- **Started from a terminal** (`cmd.exe`, PowerShell, Windows Terminal): the console
  belongs to that terminal, so it is **never hidden** — stub messages stay in your
  terminal exactly as before.
- **The package owns its console** (double-clicked from Explorer, started from a GUI
  app or another launcher): the window is hidden immediately after startup. With
  classic conhost the console window itself is hidden; under Windows Terminal (ConPTY,
  the Windows 11 default) the hosting terminal window is hidden as soon as it is
  linked to the pseudo console. Hiding does not delay payload launch and writes
  nothing to disk.
- `--console` on the command line, or `console = true` in `[app]`/config.ini, keeps the
  window visible — use this for interactive console payloads that are started by
  double-click. `--no-console` overrides a package built with `console = true`.
- While hidden, fatal errors (corrupt package, wrong password, missing entry) are
  reported with a native message box instead of vanishing with the console, and the
  prompt-mode password prompt re-shows the console window so the password can be typed.
- The hidden console still exists: stdout/stderr of the stub and of an in-memory
  payload are simply invisible, and in staticfile mode the child process inherits the
  hidden console (a GUI payload needs no console at all).

### rsfx-gui.exe (Windows/GUI subsystem)

Build the package with `rsfx-tool --gui` to prepend `rsfx-gui.exe` instead. It is
linked as `/SUBSYSTEM:WINDOWS`, so Windows never allocates a console for it — there is
no window to hide and nothing flashes before `main` runs.

- stdio: when launched from a terminal, it attaches to the parent console and keeps
  existing redirected/piped handles, so CLI output, `--help`/`--version`, and piping
  keep working. Without a terminal, invalid std handles are bound to NUL so output is
  silently discarded and Rust's stdio never fails.
- errors and passwords: with no visible console, fatal errors are reported in a native
  message box (set `RSFX_NO_MESSAGEBOX=1` to suppress the box for automation and keep
  the message on stderr instead). Prompt-mode passwords need `-p <password>` or
  `RSFX_PASSWORD` when no terminal is attached.
- `console = true` / `--console` calls `AllocConsole` and rebinds stdio, giving the
  payload a real console window (useful for console payloads started by double-click).
  With the default `console = false`: runtime-mode payload output is discarded, and in
  staticfile mode console-subsystem children are created with `CREATE_NO_WINDOW` so
  they do not pop a black box (GUI payloads show their own windows normally).
- Packages built with `rsfx-gui.exe` are otherwise identical (same blob, `mode=runtime`
  / `mode=staticfile`, encryption, CRC32, exit codes).

### staticfile mode

1. Creates a unique `%TEMP%\rSFX-<8hex>` directory.
2. Validates every entry name (`..`, absolute paths and drive letters are rejected) and
   writes the files.
3. Launches the entry with that directory as the working directory (`.bat`/`.cmd` run
   via `COMSPEC /c`) and waits for it.
4. Exit code 0 (plus the installer codes 3010/1641) counts as success: the temp directory
   is removed unless `--keep` was given. On failure or launch errors the directory is
   kept, its path printed, and the stub exits with code 5.
5. stdin/stdout/stderr and the environment are inherited unchanged.

### runtime mode (in-memory boot)

After decompressing the inner archive into memory, no payload file is written to disk.
The entry EXE is mapped manually and execution jumps to its entry point:

- Validates PE32+ x64, non-DLL; allocates the image at its preferred base (or anywhere
  else and relocates);
- Copies headers and sections (zero-filling the remainder), applies base relocations
  (DIR64/HIGHLOW/HIGH/LOW);
- Resolves the import table and delay-load imports (`LoadLibraryA` + `GetProcAddress`);
  the `GetCommandLineW/A` IAT entries are redirected to stub shims so the payload's
  CRT/std sees its own argv and `config.args`;
- Handles the TLS directory: TLS template, per-thread TLS, TLS callbacks (PROCESS_ATTACH
  on the main thread; THREAD_ATTACH/DETACH for new threads forwarded by the stub's own
  `.CRT$XLB` callback);
- Sets page protections from section flags (`PAGE_EXECUTE_READ`, etc.) and calls
  `FlushInstructionCache`;
- Overwrites the PEB `ProcessParameters->CommandLine`, calls the entry point. When the
  entry calls `ExitProcess`, its exit code propagates directly; if the entry returns,
  the stub terminates via `ExitProcess` with that return value.

Known limitations (runtime mode):

- x64 EXEs only; 32-bit/ARM64 images and DLLs are unsupported (use `staticfile`).
- The payload's `.pdata` is not registered with the system function table, so C++
  exception unwinding across the mapped image is not guaranteed; SEH crashes may not be
  caught by the payload itself.
- Module identity is still the stub: `GetModuleHandle(NULL)` / `GetModuleFileName(NULL)`
  return the rsfx package path; payload resources/manifests do not apply. Programs that
  rely on sibling data files on disk should use `staticfile`.
- Only `GetCommandLineW/A` in the payload's IAT is hooked; programs that bypass the IAT
  (read the PEB directly or resolve the API dynamically, e.g. the Go runtime) see the
  stub's original command line in runtime mode (forwarded args still work, `config.args`
  is not visible).
- Static TLS template budget is ~8 KiB (the stub's `TLS_HEADROOM`).
- Termination via payload `ExitProcess` / CRT `exit()` is the normal path; the exit code
  is the payload's own.

## Exit codes

| Code | Name | Meaning |
| --- | --- | --- |
| 0 | `EXIT_OK` | Success |
| 1 | `EXIT_INVALID_INPUT` | stub: not a package / broken config / illegal entry / wrong password; tool: bad command line or config |
| 2 | `EXIT_NO_WORKDIR` | Cannot create the temporary directory (staticfile only) |
| 3 | `EXIT_UNPACK_FAILED` | Payload read/decrypt failed; tool: compress/encrypt/write failed |
| 4 | `EXIT_EXTRACT_FAILED` | Inflate or integrity check failed (truncated, corrupted, CRC mismatch) |
| 5 | `EXIT_ENTRY_FAILED` | Entry missing, failed to start or returned non-zero (staticfile); runtime loader failure |

## Tests

```bash
cargo build --release
bash tests/e2e.sh
```

`tests/e2e.sh` compiles `tests/fixture.rs` with `rustc` as the payload and covers:
staticfile/runtime modes, argument forwarding, Unicode file names, threads and TLS,
embedded and run-time passwords (`-p` / env / stdin), console window options
(`console = true`, `--console`, `--no-console`), the GUI-subsystem stub
(`rsfx-gui.exe` subsystem check, `--gui` packaging, runtime/staticfile/encrypted runs),
tampering and truncation detection, exit-code propagation, `--keep`, `.bat` entries,
custom icons (`--icon`: resource round-trip for BMP and PNG images, GUI stub, bad-ICO
rejection), and the packer's other rejection paths (91 assertions in total).

## Layout

```
rSFX/
├── Cargo.toml                 # workspace
├── .cargo/config.toml         # MSVC static CRT
├── config.example.ini
├── README.md / README-zh.md
├── crates/
│   ├── rsfx-common/src/{lib,format,config,crypto,archive}.rs
│   ├── rsfx-tool/src/{main,icon}.rs
│   └── rsfx-stub/src/{lib,main,gui,pe,win}.rs
└── tests/{fixture.rs,e2e.sh}
```
