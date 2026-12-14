# rSFX

[English](README.md) · 简体中文

rSFX 是一款 Windows x64 自解压引导程序：把一个目录打包压缩（可选加密）后追加到 rsfx stub
可执行文件末尾，生成单文件自解压程序。运行时 stub 从自身尾部读出包，支持两种引导方式：

- `mode=runtime`：把 payload 解压到内存，**手工映射入口 PE 并从内存引导**，payload 不落盘；
- `mode=staticfile`：把 payload 解包到 `%TEMP%\rSFX-<随机>` 临时目录，启动入口程序，成功退出后清理。

主要特性：

1. **config.ini 集成进尾部压缩数据**：config.ini 原文随所有文件一起放进内层归档，统一
   DEFLATE 压缩（开启加密时一并 AES-256-GCM 加密），不存在明文 INI 配置块。
2. **支持加密解密**：AES-256-GCM 认证加密 + PBKDF2-HMAC-SHA256（20 万次迭代，随机盐）派生密钥；
   密码可嵌入包内（按包盐值混淆，自动解密）或运行时提示输入（也可 `-p` / `RSFX_PASSWORD`）。
3. **支持内存引导**（`mode=runtime`）：见下文 "runtime 模式"。
4. 包尾部有固定 40 字节 trailer，定位只需读文件最后 40 字节；头部带 CRC32 完整性校验
   （未加密包被改动也能发现）。

仅支持 Windows x64（stub 与 runtime 加载器只处理 PE32+ x64 EXE）。

同一份运行时编译出两个 stub 可执行文件：

| Stub | 子系统 | 命令行黑框 |
| --- | --- | --- |
| `rsfx.exe` | `CONSOLE` | 控制台归本进程所有时默认隐藏窗口；与终端共享的控制台永不隐藏。完整支持 CLI 与交互式密码输入。 |
| `rsfx-gui.exe` | `WINDOWS`（GUI） | 系统完全不会为它分配控制台——没有黑框、连 `main` 之前的闪烁都没有。用 `rsfx-tool --gui` 选用。 |

两种 stub 打出的包格式、启动语义完全一致。

## 组件

| 组件 | 作用 | 产物 |
| --- | --- | --- |
| `crates/rsfx-tool` | 打包器（命令行）：目录 → 归档 → 压缩 → 可选加密 → 拼到 stub 末尾 | `target/release/rsfx-tool.exe` |
| `crates/rsfx-stub` | 自解压 stub 库 + 两个二进制：控制台 stub 与 GUI 子系统 stub | `target/release/rsfx.exe`、`target/release/rsfx-gui.exe` |
| `crates/rsfx-common` | 容器格式、INI 配置解析、归档打包/解包、AES-GCM/PBKDF2、CRC32 | 库 |

第三方 crate：`flate2`（miniz_oxide，纯 Rust DEFLATE）、`aes-gcm`、`pbkdf2`、`sha2`、`getrandom`、
`windows-sys`（仅 stub）。`.cargo/config.toml` 给 MSVC 目标加了 `+crt-static`，产物不依赖
`VCRUNTIME140.dll`。

## 构建

```bash
cd E:\Code\RS\rSFX
cargo build --release
```

产物在 `target/release/`：`rsfx-tool.exe`（打包器）、`rsfx.exe`（控制台 stub）和
`rsfx-gui.exe`（Windows/GUI 子系统 stub，打包时会在 `rsfx-tool.exe` 同目录查找，也可
`--stub` 或环境变量 `RSFX_STUB` 指定）。

## 打包

```
rsfx-tool -c <config.ini> -dir <payload目录> -o <输出.exe>
```

例如把 `payload` 目录和 `config.ini` 打成 `test.exe`：

```bash
rsfx-tool -c config.ini -dir ./payload -o test.exe
```

| 选项 | 说明 |
| --- | --- |
| `-c, --config <file>` | 配置文件路径（必需） |
| `-dir, --dir, -d <path>` | 要打包的目录（递归，保留相对路径；也可为单个文件） |
| `-o, --output <exe>` | 输出自解压可执行文件（覆盖） |
| `--stub <exe>` | 指定 rsfx stub（默认：`RSFX_STUB` → 同目录 `rsfx.exe`） |
| `--gui` | 使用 Windows/GUI 子系统 stub `rsfx-gui.exe`（位于 `rsfx-tool.exe` 同目录）；不能与 `--stub` 同时使用 |
| `--icon <file.ico>` | 用给定的 Windows `.ico` 文件替换输出可执行文件的图标（文件内所有尺寸都会嵌入；支持 PNG 压缩的 256×256 图标） |
| `-p, --password <pw>` | 覆盖配置里的 `[crypto] password` |
| `--prompt` | 覆盖为 `prompt=true`（密码不写入包内） |
| `--mode <runtime\|staticfile>` | 覆盖 `[app] mode` |
| `-q, --quiet` | 只打印错误 |
| `-h, --help` / `-v, --version` | 帮助 / 版本 |

自定义图标：打包时加 `--icon app.ico`，会把图标写入输出可执行文件。工具在追加 payload 之前
改写 stub 的 `RT_GROUP_ICON` / `RT_ICON` 资源，控制台 stub 和 GUI stub 打出的包都能在资源
管理器与快捷方式中显示指定图标；包格式和运行行为不变。

打包时校验：`entry` 必须是 payload 内的安全相对路径且文件存在；`runtime` 模式要求入口是
x64 EXE（不能是 DLL、脚本）；`prompt=true` 时必须提供密码；输出与输入目录不能相同
（输出恰好写进 payload 目录时会自动排除输出文件本身）。

## config.ini

```ini
[app]
entry = app.exe          ; 入口程序，相对 payload 根目录，如 app.exe / bin/app.exe
mode  = runtime          ; runtime | staticfile（默认 staticfile）
args  =                  ; 追加给入口程序的参数（原始命令行文本）
console = false          ; true = 保留/显示 stub 命令行窗口（默认隐藏）

[crypto]
password =               ; 留空 = 不加密；非空 = AES-256-GCM 加密
prompt   = false         ; true = 运行时提示密码（或 -p / RSFX_PASSWORD），不写入包内
```

- 解析器宽容：小节/键大小写不敏感、`;`/`#` 整行注释、LF/CRLF 均可、值可带引号
  （`\"` `\\` `\n` 等转义）。未加引号的值支持行尾 ` # 注释` / ` ; 注释`。
- 值以 `"` 开头时按带转义的引号字符串解析，例如 `args = "\"quoted arg\" plain"` 会在
  命令行里追加 `"quoted arg" plain`。
- `console` 控制 stub 的命令行窗口：默认 `false` 隐藏，`true` 保留显示；详见 stub 运行时里的
  "命令行窗口" 一节。
- 未加密时包内容仍受 CRC32 完整性保护；加密时 GCM 标签同时认证密文。

## 容器格式

```
┌──────────────┬───────────────────────────────┬──────────────────────┐
│ rsfx.exe     │ payload blob                  │ trailer (40 字节)     │
└──────────────┴───────────────────────────────┴──────────────────────┘
```

- **trailer**（文件最末尾，小端）：`"RSFXTR01"` (8) + version u32 + flags u32 +
  blob_offset u64 + blob_size u64 + reserved u64。stub 只读最后 40 字节定位，stub 自身
  `.rdata` 里同样含魔数也不会误匹配，并校验 `blob_offset + blob_size + 40 == 文件大小`。
- **payload blob 头部**（明文，108 字节固定 + 可选混淆密码字节）：
  `"RSFXBL01"` + version u16 + flags u16（bit0 加密、bit1 内嵌密码）+ iterations u32 +
  salt[16] + nonce[12] + key_check[32]（SHA-256(密钥)）+ plain_size u64 +
  compressed_size u64 + stored_size u64 + checksum u32（解压后归档的 CRC32）+
  pw_len u16 + reserved u16 + masked_password[pw_len]。
- **payload body**：内层归档的原始 DEFLATE 流；加密时为 AES-256-GCM 密文（末尾 16 字节 tag）。
- **内层归档**（解压后）：`"RSFXAR01"` + config 文本（config.ini 原文）+ 条目表
  （文件/目录，UTF-8 名字，`/` 分隔），所有文件内容内联。

解密流程：`password` → PBKDF2-HMAC-SHA256(salt, iterations) → 32 字节密钥，先比对
`key_check`（错误密码立即报告），再 AES-256-GCM 解密 → 长度校验 → DEFLATE 解压
（输出上限取头部 `plain_size`）→ CRC32 校验 → 解析归档与内嵌 config。

## stub 运行时

```
<package>.exe [-q] [--keep] [-p <pw>] [--console] [-- 转发参数...]
```

| 选项 | 作用 |
| --- | --- |
| `-q, --quiet, --silent` | 只打印错误 |
| `--keep` | staticfile 模式成功退出后仍保留解包目录 |
| `-p, --password <pw>` | prompt 模式包的解密密码（也可用 `RSFX_PASSWORD`，否则交互提示，最多 3 次） |
| `--console` | 保留/显示命令行窗口（覆盖默认值与 `console = false`） |
| `--no-console` | 强制隐藏命令行窗口（覆盖 `console = true`） |
| `--` | 其后的参数原样转发给入口程序；不以 `-` 开头的未知参数也会转发 |

入口命令行 = `<entry>` + `config.args` + 转发参数；staticfile 模式用真实路径作 argv[0]，
runtime 模式 argv[0] 为 entry 相对名（如 `app.exe`）。

### 命令行窗口

默认情况下 stub 会隐藏自己的命令行黑框：

- **从终端启动**（`cmd.exe`、PowerShell、Windows Terminal）：控制台属于该终端，**绝不隐藏**，
  stub 的输出仍照常显示在终端里。
- **控制台归本进程所有**（资源管理器双击、被 GUI 程序或其它启动器拉起）：启动后立即隐藏窗口。
  经典 conhost 下直接隐藏控制台窗口本身；Windows 11 默认的 Windows Terminal（ConPTY）下，
  伪控制台窗口的宿主终端窗口一旦建立关联就隐藏。隐藏操作不写磁盘，也不阻塞 payload 启动。
- 命令行加 `--console`，或在 config.ini 的 `[app]` 里设 `console = true`，会保留/显示窗口——
  适合双击运行且需要可见输出的交互式控制台 payload；`--no-console` 可覆盖包内的 `console = true`。
- 窗口隐藏期间发生的致命错误（包损坏、密码错误、入口缺失）会弹出原生消息框提示，而不是随控制台
  一起消失；prompt 模式的密码提示会重新显示命令行窗口以便输入密码。
- 隐藏后控制台仍然存在：stub 与内存模式 payload 的 stdout/stderr 只是不可见；staticfile 模式
  的子进程继承这个隐藏控制台（GUI payload 本身不需要控制台）。

### rsfx-gui.exe（Windows/GUI 子系统）

用 `rsfx-tool --gui` 打包会改用 `rsfx-gui.exe` 作为前缀 stub。它以 `/SUBSYSTEM:WINDOWS`
链接，Windows 完全不会为它分配控制台——没有窗口可隐藏，`main` 执行前也不会闪烁。

- 标准输入输出：从终端启动时附着到父控制台并保留已有的重定向/管道句柄，CLI 输出、`--help`/
  `--version` 和管道照常可用；没有终端时把无效的 std 句柄绑到 NUL，输出被静默丢弃且 Rust stdio
  不会失败。
- 错误与密码：没有可见控制台时，致命错误用原生消息框提示（自动化场景可设
  `RSFX_NO_MESSAGEBOX=1` 抑制弹窗、改把消息写到 stderr）。prompt 模式的包在没有终端时需要用
  `-p <password>` 或 `RSFX_PASSWORD`。
- `console = true` / `--console` 会调用 `AllocConsole` 并重绑 stdio，给 payload 一个真实的
  控制台窗口（适合双击启动的控制台 payload）。默认 `console = false` 时：runtime 模式 payload
  输出被丢弃；staticfile 模式下的控制台子进程以 `CREATE_NO_WINDOW` 启动，不会弹黑框（GUI payload
  照常显示自己的窗口）。
- 用 `rsfx-gui.exe` 打出的包其它方面完全相同（同样的 blob、`mode=runtime`/`mode=staticfile`、
  加密、CRC32、退出码）。

### staticfile 模式

1. 在 `%TEMP%` 下创建唯一目录 `rSFX-<8hex>`；
2. 逐条校验条目名（拒绝 `..`、绝对路径、盘符）后写盘；
3. 以该目录为工作目录启动入口程序（`.bat`/`.cmd` 经 `COMSPEC /c` 执行并等待）；
4. 退出码 0（以及安装包常用的 3010/1641）视为成功：除非 `--keep`，删除临时目录；
   失败或无法启动时保留目录并打印路径，返回退出码 5；
5. 环境/标准输入输出原样继承。

### runtime 模式（内存引导）

把内层归档解压到内存后不写任何 payload 文件到磁盘，直接对入口 EXE 做手工映射并跳转到入口点：

- 校验 PE32+ x64、非 DLL，按 preferred base 分配内存（被占用或冲突时改用任意地址）；
- 复制头与各节（零填充剩余部分），应用基址重定位（DIR64/HIGHLOW/HIGH/LOW）；
- 解析导入表与延迟导入表（`LoadLibraryA` + `GetProcAddress`），其中 `GetCommandLineW/A` 的
  IAT 项被重定向到 stub 的 shim，让 payload 的 CRT/std 拿到自己的 argv 与 config.args；
- 处理 TLS 目录：TLS 模板、每线程 TLS、TLS 回调（主线程 PROCESS_ATTACH，新建线程
  THREAD_ATTACH/DETACH 由 stub 自己的 `.CRT$XLB` 回调转发）；
- 按节属性设置页保护（`PAGE_EXECUTE_READ` 等）并 `FlushInstructionCache`；
- 覆盖 PEB `ProcessParameters->CommandLine`，调用入口点；入口调用 `ExitProcess` 时退出码直接
  透传，若入口返回则 stub 以该返回值 `ExitProcess`。

已知限制（runtime 模式）：

- 仅 x64 EXE；32 位/ARM64 镜像、DLL 不支持（用 `staticfile`）。
- payload 的 `.pdata` 未注册到系统函数表，跨映射镜像的 C++ 异常展开不保证；SEH 崩溃可能
  无法被 payload 自己捕获。
- 模块身份仍是 stub：`GetModuleHandle(NULL)` / `GetModuleFileName(NULL)` 返回 rsfx 包自身路径，
  payload 的资源/清单不会生效；依赖磁盘上同级数据文件的程序请用 `staticfile`。
- 只 hook 了 payload IAT 中的 `GetCommandLineW/A`；绕过 IAT 直接读 PEB 或动态解析该 API 的程序
  （例如 Go 运行时）在 runtime 模式下看到的是 stub 原始命令行（转发参数仍可用，config.args 不会）。
- 静态 TLS 模板总大小上限为 stub 预留的约 8 KiB（`TLS_HEADROOM`）。
- 入口程序通过 `ExitProcess` / CRT `exit()` 结束属正常路径，退出码即 payload 的退出码。

## 退出码

| 码 | 名称 | 含义 |
| --- | --- | --- |
| 0 | `EXIT_OK` | 成功 |
| 1 | `EXIT_INVALID_INPUT` | stub：不是包/配置损坏/入口非法/密码错误；tool：命令行或配置错误 |
| 2 | `EXIT_NO_WORKDIR` | 无法创建临时目录（仅 staticfile） |
| 3 | `EXIT_UNPACK_FAILED` | payload 读取/解密失败；tool：压缩/加密/写入失败 |
| 4 | `EXIT_EXTRACT_FAILED` | 解压或校验失败（截断、损坏、CRC 不符） |
| 5 | `EXIT_ENTRY_FAILED` | 入口缺失、无法启动或返回非零（staticfile）；runtime 加载失败 |

## 测试

```bash
cargo build --release
bash tests/e2e.sh
```

`tests/e2e.sh` 会用 `rustc` 现场编译 `tests/fixture.rs` 作为 payload，覆盖：staticfile/runtime
两种模式、参数转发、Unicode 文件名、线程与 TLS、内嵌密码与运行时密码（`-p`/环境变量/stdin）、
篡改与截断检测、退出码透传、`--keep`、`.bat` 入口、命令行窗口选项（`console = true`、
`--console`、`--no-console`）、GUI 子系统 stub（`rsfx-gui.exe` 子系统校验、`--gui` 打包、
runtime/staticfile/加密运行）、自定义图标（`--icon`：BMP 与 PNG 图像资源回读、GUI stub、非法 ICO
拒绝）、以及 tool 的各种拒绝路径（共 91 项断言）。

## 目录结构

```
rSFX/
├── Cargo.toml                 # workspace
├── .cargo/config.toml         # MSVC 静态 CRT
├── config.example.ini
├── README.md / README-zh.md
├── crates/
│   ├── rsfx-common/src/{lib,format,config,crypto,archive}.rs
│   ├── rsfx-tool/src/{main,icon}.rs
│   └── rsfx-stub/src/{lib,main,gui,pe,win}.rs
└── tests/{fixture.rs,e2e.sh}
```
