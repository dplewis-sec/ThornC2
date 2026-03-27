# Rizzo C2

A modular command and control framework with a component-based payload pipeline, interactive operator console, and pluggable transport channels.

---

## Features

- **Component-based payload assembly** — swap crypto, channel, and execution components independently per build; assembler merges dependencies and compiles automatically
- **Multiple transport channels** — HTTP (WinHTTP, no reqwest/tokio) and DNS TXT; additional channels drop in without touching the core
- **Multi-language implants and stations** — Rust (compiled, Windows x64), Python, PowerShell, Ruby
- **AES-256-CBC encrypted comms** — station handles encrypt/decrypt; Rizzo API speaks plaintext internally
- **Shellcode delivery** — PE → shellcode via donut; PPID-spoofed process injection stager
- **Phishing delivery** — LNK shortcut generation, obfuscated JScript dropper, ZIP smuggling (shellcode injected between file data and Central Directory)
- **Extensible module system** — drop in a `manifest.js` + `TaskHandler.js` to add new task types; reload without restart
- **Interactive operator console** — `rizzo-cli.py` with shell sessions, task history, payload building, and rat management

---

## Architecture

```
Operator  (rizzo-cli.py)
    │  HTTPS + cookie auth
    ▼
Rizzo API  (index.js : 1337)  ←→  SQLite
    │  plaintext  task_id:base64(payload)
    ▼
Station  (port 80/443 or 53)
    │  AES-256-CBC encrypted
    ▼
Implant  (target)
```

---

## Quick Start

**Requirements:** Node.js 18/20, Python 3.8+, npm

```bash
git clone <repo>
cd rizzo2-0
npm install
pip install -r requirements.txt
mkdir -p db && node index.js
```

The API starts on port **1337**. Connect the CLI:

```bash
python3 rizzo-cli.py
rizzo » config https://<host> <api_key>
```

---

## Building Payloads

Rust implants and stagers target Windows x64 and require:

```bash
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
source ~/.cargo/env
rustup target add x86_64-pc-windows-gnu
sudo apt install mingw-w64 donut
```

From the CLI:

```
build config          set AES key, IV, C2 URL, implant ID
build all             assemble → compile → patch → donut
build stager          stager only
build implant         implant only
build jscript         obfuscated JScript dropper
build lnk             LNK phishing shortcut
build zip             ZIP with smuggled shellcode
```

Artifacts are written to `backdoors/` at the project root.

For interpreted implants and stations (Python, PowerShell, Ruby):

```
generate                      list available generators
generate python               assemble Python implant
generate station python       assemble Python station
```

---

## DNS Channel

The DNS TXT channel tunnels C2 traffic through TXT record queries. Setup requires delegating a subdomain's NS record to your server:

```
c2.example.com.    NS   ns1.c2.example.com.
ns1.c2.example.com.  A  <your-c2-ip>
```

Install the extra dependency, generate the station, and build the implant with the DNS TXT channel selected at the component picker:

```bash
pip install dnslib
```

```
build config                  set Station base URL → c2.example.com
generate station python       select DNS TXT channel, enter domain + Rizzo API URL
build implant                 select DNS TXT channel at picker
sudo python3 backdoors/stations/station_python_<ts>.py
```

---

## Component System

Payloads are assembled from components in `code_snippets/implants_and_stations/`. Each component is a directory containing a `manifest.js` and a source file.

**Implant assembly order:** `config → crypto → channel → sleep → execution → main`

**Station assembly order:** `station_crypto → station_channel`

Adding a new component means creating a new directory. The assembler picks it up automatically and presents it as a selectable option at build time.

**Available channels:**

| Channel | Transport | Implant | Station |
|---------|-----------|---------|---------|
| `http_winhttp` | HTTP | Rust | Python |
| `dns_txt` | DNS TXT | Rust | Python |

---

## Module System

Modules extend what tasks the API can dispatch. They live in `code_snippets/modules/<task_type>/<name>/` and consist of a `manifest.js` and a `TaskHandler.js`.

Run `reload` in the CLI to pick up new modules without restarting the server.

---

## Disclaimer

For authorized security testing and research only.
