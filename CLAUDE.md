# ThornC2 — Codebase Reference

## Architecture Overview

```
Operator CLI (Python)
    ↓  HTTPS + API key
C2 Server (Node.js / Fastify + SQLite)
    ↓  HTTP beacon
Station (Python HTTP proxy) — optional relay tier
    ↓  HTTP beacon
Implant (Rust, compiled Windows x64)
```

The implant beacons to the station or directly to the C2 server. The station is a lightweight proxy that forwards encrypted task data. All beacon traffic is AES-256-CBC encrypted. The implant is a compiled Rust binary assembled from components (evasion, execution, crypto, channel, config, main).

---

## Repository Layout

```
thorn-server.js              Node.js C2 server (Fastify, SQLite)
thorn.py                     CLI entry point
cli/                         Operator CLI (Python cmd.Cmd)
builder/                     Build system
code_snippets/               All payload components and modules
tools/                       Native tools (ThornLDR, COFF loader, lnk-it-up)
backdoors/                   Build output (implants, stagers, stations)
db/                          SQLite database
loader/                      ThornLDR Rust crate
```

---

## CLI (`cli/`)

| File | Purpose |
|------|---------|
| `rats.py` | Rat management, shell, task dispatch, PS modules, inject, BOF, SOCKS5, upload/download |
| `build.py` | Build commands — implant, stager, station, JScript, LNK, ZIP, encrypt |
| `post.py` | Operator-side impacket wrappers (secretsdump, kerberoast, psexec, etc.) |
| `help.py` | Help text and command group definitions |
| `log.py` | Activity log and report export |
| `users.py` | Multi-operator user management |
| `api.py` | HTTP session helpers, `rat_url()`, `check()` |
| `ui.py` | Terminal UI helpers (colors, tables, formatting) |

### Key CLI state (on RatsMixin instance)
- `self.active_rat` — currently selected rat ID
- `self._rat_mode` — `'ps'` or `'cmd'`, set with `mode ps|cmd` command; gates PS modules
- `self._socks5_task_id` / `self._socks5_port` — active SOCKS5 proxy state for auto-proxychains

### Adding a new CLI command
Add `do_<name>` method to the appropriate Mixin class in `cli/rats.py` or `cli/build.py`. Add help entry in `cli/help.py` `_RAT_CMDS` or `_HELP_GROUPS`.

---

## C2 Server (`thorn-server.js`)

Single-file Node.js server using Fastify + better-sqlite3.

### Key endpoints
- `GET  /api/rats` — list rats
- `GET  /api/rats/:id/info` — rat info (host, user, domain, task_type) — LEFT JOINs implants
- `POST /api/rats/:id/add_task` — queue a task for a rat
- `GET  /api/rats/:id/task` — implant polls this; returns encrypted task instruction
- `POST /api/rats/:id/task_io` — implant posts task output; some modules use this for bidirectional IO (SOCKS5)
- `POST /api/build` — trigger server-side build job
- `POST /api/implant/save` — register a built implant in DB
- `GET  /api/search/modules` — find modules by task_type/title

### Task lifecycle
1. Operator dispatches task → stored in `tasks` table with `module_id`
2. Implant polls `GET /task` → server calls `TaskHandler.getTask()` → returns encrypted instruction
3. Implant sends result → `POST /task_io` → server calls `TaskHandler.taskIO()` → marks complete

### Module routing
Server loads all `code_snippets/modules/*/TaskHandler.js` files at startup. A task's `module_id` determines which TaskHandler handles it.

---

## Implant Components (`code_snippets/implants_and_stations/Rust/`)

The assembler (`builder/bab/assemble.py`) copies all `.rs` files from each selected component directory into a flat `src/` layout, then compiles.

### Component types

| Type | Directory | Notes |
|------|-----------|-------|
| main | `main/beacon_loop/` | Entry point, beacon loop, cleanup_loader_blob |
| execution | `execution/os_shell/` or `execution/powershell_clr/` | Command dispatch |
| evasion | `evasion/<name>/` | Multiple supported; combined into single `evade()` |
| crypto | `crypto/aes_256_cbc/` | AES-256-CBC encrypt/decrypt |
| channel | `channel/http_winhttp/` | WinHTTP beacon transport |
| config | `config/magic_patch/` | IMPLANT_CONFIG struct patched post-compile |
| sleep | `sleep/wfso_evasive/` | Evasive sleep |

### Execution components

**`os_shell`** — runs commands via `cmd.exe /c`. No AMSI bypass. 8191 char command-line limit applies (breaks large PS scripts).

**`powershell_clr`** — hosts CLR in-process via `rustclr`. Runs PS natively without spawning `powershell.exe`. Requires `amsi_hwbp` evasion for AMSI bypass.

Key files:
- `execution/powershell_clr/exec.rs` — `ps_exec()` sends raw PS script to CLR
- `execution/os_shell/exec.rs` — `run()` dispatches to cmd.exe or native handlers
- Both files handle: `SLEEP:`, `UPLOAD:`, `DOWNLOAD:`, `SHELLCODE:`, `SHELLCODE_INLINE:`, `BOF_INLINE:`, `REVSHELL:`, `INJECT:`, `SOCKS5_START:`, `!info`, `DIE`

### Evasion components

| Component | Technique | Notes |
|-----------|-----------|-------|
| `amsi_hwbp` | Hardware breakpoint DR1 on AmsiScanBuffer | No memory patching, bypasses AmsiRegistrationProtection. Use with powershell_clr |
| `etw_hwbp` | Hardware breakpoint DR0 on EtwEventWrite | No memory patching |
| `etw_patch` | Patches EtwEventWrite → xor eax,eax; ret | Requires VirtualProtect |
| `ntdll_unhook` | Remaps ntdll .text from clean disk copy | Run before etw_patch |
| `amsi_etw_patch` | Patches AmsiOpenSession → E_INVALIDARG + ETW patch | Blocked by Sophos AmsiRegistrationProtection |
| `amsi_etw_ntdll` | ntdll unhook + ETW patch, no AMSI | Used when native AMSI patching is blocked |
| `anti_sandbox_hammer` | CPU spin loop to exhaust sandbox timeout | |
| `anti_debug` | Anti-debug checks | |
| `block_dll_policy` | Blocks non-Microsoft DLL loads | |
| `self_delete` | Deletes implant binary after execution | |

**Important**: Sophos's `AmsiRegistrationProtection` detects any `VirtualProtect` call on amsi.dll pages. Use `amsi_hwbp` instead of `amsi_etw_patch` against Sophos.

### Inject component (`inject.rs`)
Copied alongside the execution component's `.rs` files. Handles `INJECT:<method>:<pid>:<b64_ciphertext>`.
- `section_map` — NtCreateSection shared mapping, preferred for existing processes
- `module_stomp` — overwrites xpsservices.dll .text, MEM_IMAGE backing
- `classic` — VirtualAllocEx + WriteProcessMemory + CreateRemoteThread

**Rule**: `module_stomp` only works with `spawn_stomp` (child process). For existing processes use `section_map` or `classic`.

---

## Modules (`code_snippets/modules/`)

Each module has `manifest.js` (metadata + task_type) and `TaskHandler.js` (server-side logic).

| task_type | Module | Notes |
|-----------|--------|-------|
| `os_shell` | shell_command, shell_script | General command execution |
| `ps_mimikatz` | invoke_mimikatz | Requires `mode ps` (powershell_clr rat) |
| `ps_kerberoast` | kerberoast | Requires `mode ps` |
| `ps_lsass_dump` | lsass_dump | Requires `mode ps` |
| `ps_sharphound` | sharphound | Requires `mode ps` |
| `ps_portscan` | portscan | Requires `mode ps` |
| `ps_powerupsql` | powerupsql | Requires `mode ps` |
| `process_inject` | process_inject | inject shellcode into PID |
| `bof_inline` | bof_inline | COFF BOF execution |
| `shellcode_load_inline` | inline | Inline shellcode delivery |
| `socks5_proxy` | socks5_proxy | Multiplexed TCP over HTTP beacon |
| `download` | download | File pull from implant |
| `upload` | upload | File push to implant |
| `revshell` | tcp_relay | Reverse shell TCP relay |
| `implant_control` | die, sleep_config | Implant lifecycle |

**PS modules**: The CLI's `_encode_ps()` sends raw script content (not `powershell -EncodedCommand`) when `self._rat_mode == 'ps'`. All PS module commands are gated behind `_need_ps_rat()`.

---

## Builder (`builder/`)

### `builder/bab/`

| File | Purpose |
|------|---------|
| `assemble.py` | Assembles Rust crate from component snippets into temp dir; copies all `.rs` files flat |
| `build.py` | Runs cargo, patches config bytes into binary, renames artifacts with `shutil.move` |
| `config.py` | Build config load/save; auto-generates AES key/IV; stager_url derived from station+filename |
| `cargo.py` | Cargo.toml generation from component manifests |
| `jscript.py` | JScript stager generation (homebrew obfuscation — to be replaced) |
| `lnk.py` | LNK phishing file generation via lnk-it-up |
| `zip.py` | ZIP payload smuggling (THORNPLD magic appended after EOCD) |
| `bof.py` | BOF packing + encryption |
| `loader.py` | ThornLDR stub rebuild |
| `generate.py` | Interpreted language implant/stager generators |

### Build profiles (`builder/profiles.json`)
AV-specific presets. Each profile sets `component_evasion`, `component_execution`, `component_stager`, `component_stager_inject`, `component_stager_crypto`, `loader_features`.

Current profiles: `sophos`, `elastic`, `defender`, `crowdstrike`.

**Sophos profile**: `thornldr_stager` + `section_map` inject + `powershell_clr` execution + `amsi_hwbp,ntdll_unhook,etw_patch,anti_sandbox_hammer,self_delete`.

### Config auto-generation
`config.py` auto-generates AES-256 key/IV (32 + 16 bytes hex) on first run. Stager URL is always derived as `station_url + "/" + stager_filename` — no separate Implant URL prompt.

---

## Stagers (`code_snippets/stagers/Rust/`)

| Stager | Notes |
|--------|-------|
| `exe/thornldr_stager` | PE loader with module_stomp or section_map injection. No-std, no CRT. Requires evasion stack to work reliably |
| `exe/ppid_spoof` | PPID spoofing + CreateRemoteThread. More reliable for testing |
| `exe/direct_exec` | Direct execution, no injection |
| `exe/dynamic_inject` | Dynamic process selection + injection |
| `inject/section_map` | Section-mapped injection technique |
| `inject/module_stomp` | Module stomping (MEM_IMAGE) |
| `inject/spawn_stomp` | Spawns child process + stomps it |

**ThornLDR**: Pre-compiled stub at `tools/thornldr_stub.bin`. Rebuilt with `build thornldr`. Reads `THORNBLB` magic from xpsservices.dll header area after injection.

---

## Tools

- `tools/thornldr/` — ThornLDR PE loader source (Rust, no_std)
- `tools/coff_loader/` — COFF/BOF inline loader source (Rust)
- `tools/lnk-it-up/` — LNK file generator
- `code_snippets/tools/original/pwsh/` — PS1 post-ex tools (Invoke-Mimikatz, SharpHound, etc.)
- `code_snippets/tools/original/exe/` — EXE tools (Snaffler, Certipy)
- `code_snippets/tools/original/python/impacket/` — Bundled impacket scripts

---

## Post-Exploitation CLI (`cli/post.py`)

Operator-side impacket wrappers. All commands auto-detect active SOCKS5 proxy and wrap with `proxychains4` if running.

Uses `_rat_target()` to auto-fill host/domain from active rat info. Target format: `DOMAIN/user:pass@host`.

Impacket: detects installed library via `importlib.import_module("impacket")`; falls back to `$PATH` if bundled scripts can't find the library.

---

## SOCKS5 (`code_snippets/modules/socks5/`)

Wire protocol (station ↔ implant, newline-delimited):
- `C:<ch>:<host>:<port>` — connect request
- `K:<ch>` — connected OK
- `E:<ch>:<reason>` — connect error
- `D:<ch>:<b64data>` — tunnel data (bidirectional)
- `X:<ch>` — channel close
- `S` — stop proxy

`TaskHandler.js` listens on `127.0.0.1:<port>`, handles SOCKS5 handshake, multiplexes connections. On `EADDRINUSE`, sets `this.failed = true` and sends `S` frame on next poll (implant exits cleanly without crashing server).

---

## JScript Stagers (`code_snippets/stagers/JScript/`)

Scaffolded templates, not yet wired into the builder (in progress — replacing `builder/bab/jscript.py`).

- `download/stager.js` — XMLHTTP download → write to %TEMP% → execute. No PowerShell.
- `zip_embed/stager.js` — reads AES-encrypted payload from ZIP, decrypts via .NET COM interop, executes.

Template variables use `{{VAR}}` syntax for build-time substitution.

---

## Known Constraints

- **Sophos AmsiRegistrationProtection**: blocks any `VirtualProtect` on amsi.dll pages. Use `amsi_hwbp` (hardware breakpoint) not `amsi_etw_patch`.
- **cmd.exe 8191 char limit**: breaks PS module delivery via `os_shell`. Use `powershell_clr` + `mode ps`.
- **ThornLDR stager**: requires evasion stack (specifically the Sophos profile) to call back reliably. Use `ppid_spoof` stager for isolated testing.
- **module_stomp inject technique**: only works with `spawn_stomp` stager (child process). For existing process injection, use `section_map`.
- **`mod inject;` placement**: must be declared in `main.rs` (crate root), not in `exec.rs`, because assembler copies all `.rs` files flat into `src/`.
- **`Win32_Security` cargo feature**: required for `CreateThread` and `CreateRemoteThread` in windows 0.58.
- **rustclr**: creates a new runspace per `execute()` call. Very large scripts (Invoke-Mimikatz ~2.2MB) may hang or crash. Under investigation.
