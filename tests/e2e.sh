#!/usr/bin/env bash
# End-to-end test for rSFX. Run from the repository root after
# `cargo build --release`:
#   bash tests/e2e.sh
set -u

ROOT="$(pwd)"
ROOT_NATIVE="$(pwd -W 2>/dev/null || echo "$ROOT")"
TOOL="$ROOT/target/release/rsfx-tool.exe"
STUB="$ROOT/target/release/rsfx.exe"
WORK="$ROOT/target/e2e"
PASS=0
FAIL=0

if [ ! -f "$TOOL" ] || [ ! -f "$STUB" ]; then
  echo "build first: cargo build --release" >&2
  exit 2
fi

rm -rf "$WORK"
mkdir -p "$WORK"
cd "$WORK" || exit 1

# ---------------------------------------------------------------- fixtures
mkdir -p "payload dir/子目录" "payload dir/empty"
rustc -O "$ROOT_NATIVE/tests/fixture.rs" -o "payload dir/app.exe" || exit 1
printf 'hello data\n' > "payload dir/data.txt"
printf '你好 rSFX\n' > "payload dir/子目录/数据 文件.txt"
printf '%s\r\n' '@echo off' 'echo [batch] hello from batch %*' 'echo ran > batch-ran.txt' > "payload dir/run.bat"

ok() { PASS=$((PASS + 1)); echo "  ok   $1"; }
bad() { FAIL=$((FAIL + 1)); echo "  FAIL $1"; }

check_contains() { # file needle label
  if grep -qF -- "$2" "$1"; then ok "$3"; else bad "$3 (missing: $2)"; fi
}
check_not_contains() {
  if grep -qF -- "$2" "$1"; then bad "$3 (unexpected: $2)"; else ok "$3"; fi
}
check_exit() { # expected actual label
  if [ "$1" = "$2" ]; then ok "$3"; else bad "$3 (exit $2, expected $1)"; fi
}

cfg_static() {
  cat > "$1" <<'EOF'
[app]
entry = app.exe
mode = staticfile
args = --from-config hello
EOF
}
cfg_runtime() {
  cat > "$1" <<'EOF'
[app]
entry = app.exe
mode = runtime
args = "\"quoted arg\" plain"
EOF
}

# ------------------------------------------------------- 1. staticfile mode
cfg_static cfg-static.ini
"$TOOL" -c cfg-static.ini -dir "./payload dir" -o static.exe > tool-static.log 2>&1
check_exit 0 $? "tool builds static package"
./static.exe > out-static.txt 2>&1
check_exit 0 $? "static package exits 0"
check_contains out-static.txt "[fixture] hello" "static: entry ran"
check_contains out-static.txt '"--from-config", "hello"' "static: config args passed"
check_contains out-static.txt "data.txt=true" "static: sibling file extracted"
check_contains out-static.txt "unicode=你好 rSFX" "static: unicode path extracted"
check_contains out-static.txt "thread_sum=149985000" "static: threads work"
if [ -f fixture-ran.txt ]; then bad "static: payload wrote into temp dir (not cwd)"; else ok "static: ran inside temp dir and cleaned up"; fi

# ------------------------------------------------------------- 2. runtime
cfg_runtime cfg-runtime.ini
"$TOOL" -c cfg-runtime.ini -dir "./payload dir" -o runtime.exe > tool-runtime.log 2>&1
check_exit 0 $? "tool builds runtime package"
./runtime.exe foo "bar baz" > out-runtime.txt 2>&1
check_exit 0 $? "runtime package exits 0"
check_contains out-runtime.txt "[fixture] hello" "runtime: entry ran from memory"
check_contains out-runtime.txt '"quoted arg", "plain", "foo", "bar baz"' "runtime: config args + forwarded args"
check_contains out-runtime.txt "thread_sum=149985000" "runtime: threads work"
check_contains out-runtime.txt "data.txt=false" "runtime: payload files stay in memory (no disk extraction)"
check_contains out-runtime.txt "exe=" "runtime: entry reached"
rm -f fixture-ran.txt

# --------------------------------------------------- 2b. console window options
cat > cfg-console.ini <<'EOF'
[app]
entry = app.exe
mode = runtime
console = true
EOF
"$TOOL" -c cfg-console.ini -dir "./payload dir" -o console.exe > tool-console.log 2>&1
check_exit 0 $? "tool accepts [app] console = true"
./console.exe > out-console.txt 2>&1
check_exit 0 $? "package with console=true runs"
check_contains out-console.txt "[fixture] hello" "console=true: entry ran"
./runtime.exe --console > out-console2.txt 2>&1
check_exit 0 $? "--console flag accepted"
if grep -qF -- '"--console"' out-console2.txt; then bad "--console must not be forwarded to the entry"; else ok "--console is consumed by the stub"; fi
./runtime.exe --no-console > out-console3.txt 2>&1
check_exit 0 $? "--no-console flag accepted"
rm -f fixture-ran.txt

# ------------------------------------------------- 3. encryption embedded
cat > cfg-enc.ini <<'EOF'
[app]
entry = app.exe
mode = runtime
[crypto]
password = Sup3r-Secret!2026
prompt = false
EOF
"$TOOL" -c cfg-enc.ini -dir "./payload dir" -o enc.exe > tool-enc.log 2>&1
check_exit 0 $? "tool builds encrypted package"
if grep -qa "Sup3r-Secret" enc.exe; then bad "enc: password leaked in plaintext"; else ok "enc: password not in plaintext"; fi
if grep -qa "quoted arg" enc.exe || grep -qa "entry = app.exe" enc.exe; then bad "enc: config not encrypted"; else ok "enc: config is inside the encrypted blob"; fi
./enc.exe > out-enc.txt 2>&1
check_exit 0 $? "encrypted runtime package exits 0"
check_contains out-enc.txt "[fixture] hello" "enc: entry ran"
check_contains out-enc.txt "thread_sum=149985000" "enc: threads work"

# ------------------------------------------------------ 4. prompt password
cat > cfg-prompt.ini <<'EOF'
[app]
entry = app.exe
mode = staticfile
[crypto]
password = Prompt-Pass-42
prompt = true
EOF
"$TOOL" -c cfg-prompt.ini -dir "./payload dir" -o prompt.exe > tool-prompt.log 2>&1
check_exit 0 $? "tool builds prompt-password package"
if grep -qa "Prompt-Pass-42" prompt.exe; then bad "prompt: password leaked in plaintext"; else ok "prompt: password not stored"; fi
./prompt.exe -p wrong > out-p1.txt 2>&1
check_exit 1 $? "prompt: wrong -p rejected"
check_contains out-p1.txt "wrong password" "prompt: wrong password message"
./prompt.exe -p 'Prompt-Pass-42' > out-p2.txt 2>&1
check_exit 0 $? "prompt: right -p works"
RSFX_PASSWORD='Prompt-Pass-42' ./prompt.exe > out-p3.txt 2>&1
check_exit 0 $? "prompt: RSFX_PASSWORD works"
printf 'Prompt-Pass-42\n' | ./prompt.exe > out-p4.txt 2>&1
check_exit 0 $? "prompt: stdin prompt works"
check_contains out-p4.txt "Password:" "prompt: asked for password"

# ---------------------------------------------------------- 5. tamper/corrupt
python - <<'PY'
import os
for src, dst in [("static.exe", "tamper-plain.exe"), ("enc.exe", "tamper-enc.exe")]:
    d = bytearray(open(src, "rb").read())
    d[len(d) - 2000] ^= 0x80
    open(dst, "wb").write(d)
d = open("static.exe", "rb").read()
open("trunc.exe", "wb").write(d[:-20])
PY
./tamper-enc.exe > out-te.txt 2>&1
check_exit 3 $? "tamper: encrypted package rejected"
check_contains out-te.txt "decryption failed" "tamper: AES-GCM error reported"
./tamper-plain.exe > out-tp.txt 2>&1
check_exit 4 $? "tamper: unencrypted package rejected by checksum"
./trunc.exe > out-tr.txt 2>&1
check_exit 1 $? "truncated package rejected"

# ----------------------------------------------------------- 6. entry exit codes
cfg_static cfg-exit.ini
"$TOOL" -q -c cfg-exit.ini -dir "./payload dir" -o exit.exe
./exit.exe --exit 7 > out-exit.txt 2>&1
check_exit 5 $? "non-zero entry exit -> EXIT_ENTRY_FAILED"
check_contains out-exit.txt "exited with code 7" "entry exit code reported"
check_contains out-exit.txt "extraction directory was kept" "failed run keeps extraction dir"
./runtime.exe --exit 9 > out-rexit.txt 2>&1
check_exit 9 $? "runtime: entry ExitProcess code propagates directly"

# ------------------------------------------------------------ 7. keep option
./static.exe --keep > out-keep.txt 2>&1
check_exit 0 $? "static --keep exits 0"
KEEP_DIR=$(grep -F "extraction kept at:" out-keep.txt | sed 's/.*extraction kept at: //' | tr -d '\r')
if [ -n "$KEEP_DIR" ] && [ -d "$KEEP_DIR" ]; then ok "static --keep kept the directory"; rm -rf "$KEEP_DIR"; else bad "static --keep did not keep the directory"; fi

# ------------------------------------------------------------ 8. batch entry
cat > run.bat <<'EOF'
@echo off
setlocal
cd /d "%~dp0"
echo [wrapper] %*
call "%~dp0payload dir\run.bat" %*
EOF
cat > cfg-bat.ini <<'EOF'
[app]
entry = run.bat
mode = staticfile
EOF
"$TOOL" -q -c cfg-bat.ini -dir "./payload dir" -o bat.exe
./bat.exe > out-bat.txt 2>&1
check_exit 0 $? "batch entry exits 0"
check_contains out-bat.txt "[batch] hello from batch" "batch entry ran via cmd"

# ----------------------------------------------------------- 9. tool errors
cat > cfg-badentry.ini <<'EOF'
[app]
entry = missing.exe
mode = staticfile
EOF
"$TOOL" -c cfg-badentry.ini -dir "./payload dir" -o bad1.exe > out-bad1.txt 2>&1
check_exit 1 $? "tool rejects missing entry"
cat > cfg-escape.ini <<'EOF'
[app]
entry = ../outside.exe
mode = staticfile
EOF
"$TOOL" -c cfg-escape.ini -dir "./payload dir" -o bad2.exe > out-bad2.txt 2>&1
check_exit 1 $? "tool rejects entry escaping payload"
cat > cfg-batrt.ini <<'EOF'
[app]
entry = run.bat
mode = runtime
EOF
"$TOOL" -c cfg-batrt.ini -dir "./payload dir" -o bad3.exe > out-bad3.txt 2>&1
check_exit 1 $? "tool rejects non-PE entry for runtime mode"
cat > cfg-badprompt.ini <<'EOF'
[app]
entry = app.exe
mode = staticfile
[crypto]
prompt = true
EOF
"$TOOL" -c cfg-badprompt.ini -dir "./payload dir" -o bad4.exe > out-bad4.txt 2>&1
check_exit 1 $? "tool rejects prompt=true without password"
"$STUB" -q > out-stub.txt 2>&1
check_exit 1 $? "bare stub is not a package"

# --------------------------------------------------- 10. rsfx-gui.exe (GUI subsystem)
GUI_STUB="$ROOT/target/release/rsfx-gui.exe"
if [ -f "$GUI_STUB" ]; then
  python - "$ROOT_NATIVE/target/release/rsfx.exe" "$ROOT_NATIVE/target/release/rsfx-gui.exe" <<'PY' > out-subsys.txt
import struct, sys
for n in sys.argv[1:]:
    d = open(n, "rb").read()
    pe = struct.unpack_from("<I", d, 0x3c)[0]
    print(n.replace("\\", "/").split("/")[-1], struct.unpack_from("<H", d, pe + 24 + 68)[0])
PY
  check_contains out-subsys.txt "rsfx.exe 3" "rsfx.exe is a console-subsystem image"
  check_contains out-subsys.txt "rsfx-gui.exe 2" "rsfx-gui.exe is a Windows/GUI-subsystem image"

  "$TOOL" --gui -c cfg-runtime.ini -dir "./payload dir" -o gui-runtime.exe > tool-gui-rt.log 2>&1
  check_exit 0 $? "tool builds runtime package with --gui"
  check_contains tool-gui-rt.log "rsfx-gui.exe" "tool reports the GUI stub"
  RSFX_NO_MESSAGEBOX=1 ./gui-runtime.exe foo "bar baz" > out-gui-rt.txt 2>&1
  check_exit 0 $? "GUI runtime package exits 0"
  check_contains out-gui-rt.txt "[fixture] hello" "GUI runtime: entry ran from memory"
  check_contains out-gui-rt.txt '"quoted arg", "plain", "foo", "bar baz"' "GUI runtime: args forwarded"
  check_contains out-gui-rt.txt "thread_sum=149985000" "GUI runtime: threads work"
  rm -f fixture-ran.txt

  "$TOOL" --gui -c cfg-static.ini -dir "./payload dir" -o gui-static.exe > tool-gui-sf.log 2>&1
  check_exit 0 $? "tool builds staticfile package with --gui"
  RSFX_NO_MESSAGEBOX=1 ./gui-static.exe > out-gui-sf.txt 2>&1
  check_exit 0 $? "GUI staticfile package exits 0"
  check_contains out-gui-sf.txt "[fixture] hello" "GUI staticfile: entry ran"
  check_contains out-gui-sf.txt "unicode=你好 rSFX" "GUI staticfile: unicode path extracted"
  check_contains out-gui-sf.txt "data.txt=true" "GUI staticfile: sibling file extracted"
  if [ -f fixture-ran.txt ]; then bad "GUI staticfile: ran in temp dir and cleaned up"; else ok "GUI staticfile: ran in temp dir and cleaned up"; fi

  "$TOOL" --gui -q -c cfg-prompt.ini -dir "./payload dir" -o gui-prompt.exe
  check_exit 0 $? "tool builds prompt-password package with --gui"
  RSFX_NO_MESSAGEBOX=1 ./gui-prompt.exe -p 'Prompt-Pass-42' > out-gui-p1.txt 2>&1
  check_exit 0 $? "GUI prompt: right -p works"
  RSFX_NO_MESSAGEBOX=1 ./gui-prompt.exe -p wrong > out-gui-p2.txt 2>&1
  check_exit 1 $? "GUI prompt: wrong -p rejected"

  python - <<'PY'
d = bytearray(open("gui-runtime.exe", "rb").read())
d[len(d) - 2000] ^= 0x80
open("gui-tamper.exe", "wb").write(d)
PY
  RSFX_NO_MESSAGEBOX=1 ./gui-tamper.exe > out-gui-tamper.txt 2>&1
  check_exit 4 $? "GUI stub: tampered package rejected"
  check_contains out-gui-tamper.txt "rSFX:" "GUI stub: error reported on stderr"
  "$TOOL" --gui --stub rsfx.exe -c cfg-static.ini -dir "./payload dir" -o gui-bad.exe > out-gui-bad.txt 2>&1
  check_exit 1 $? "tool rejects --gui combined with --stub"
else
  bad "rsfx-gui.exe was not built"
fi

echo
echo "passed: $PASS  failed: $FAIL"
[ "$FAIL" = 0 ]
