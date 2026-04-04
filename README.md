# Thorn C2

A modular command and control framework with a component-based payload pipeline, interactive operator console, and pluggable transport channels.

---

## Features

- **Component-based payload assembly** — swap crypto, channel, evasion, and execution components independently per build; assembler merges dependencies and compiles automatically
- **Multiple transport channels** — HTTP (WinHTTP, no reqwest/tokio) and DNS TXT; additional channels drop in without touching the core
- **Multi-language implants and stations** — Rust (compiled, Windows x64), Python, PowerShell, Ruby
- **AES-256-CBC encrypted comms** — station handles encrypt/decrypt; Thorn API speaks plaintext internally
- **Shellcode delivery** — PE → shellcode via ThornLDR (custom reflective loader); PPID-spoofed process injection stager
- **Phishing delivery** — LNK shortcut generation, obfuscated JScript dropper, ZIP smuggling (shellcode injected between file data and Central Directory)
- **Extensible module system** — drop in a `manifest.js` + `TaskHandler.js` to add new task types; reload without restart
- **TCP reverse shell** — interactive shell via station relay; no polling latency, PPID-spoofed implant connects back through the same host
- **Traffic cover** — HTTP station masquerades as nginx, redirects all non-beacon traffic to a configurable URL
- **Multi-user operator console** — per-user API keys, per-implant access control, engagement log and markdown report export

---

## Architecture

```
Operator  (thorn.py)
    │  HTTPS + per-user API key
    ▼
Caddy  (443)  ←  TLS termination, reverse proxy
    │
Thorn API  (index.js : 1337)  ←→  SQLite
    │  plaintext  task_id:base64(payload)
    ▼
Station  (port 80/HTTP  +  port 4444/TCP relay)
    │  AES-256-CBC encrypted (HTTP)
    ▼
Implant  (target, running in sihost.exe via PPID-spoofed injection)
```

The TCP relay runs as a second listener on the station. For interactive shells, thorn connects first and presents a 4-byte session token; the implant connects second with the same token; the relay bridges both sides so neither party needs a direct route to the other.

---

## Quick Start (Development)

**Requirements:** Node.js 18.13, Python 3.8+, Docker

**1. Install Node.js 18.13:**

```bash
curl -fsSL https://deb.nodesource.com/setup_18.x | sudo -E bash -
sudo apt install -y nodejs
```

**2. Install Docker:**

```bash
sudo apt install -y docker.io
```

**3. Clone and install dependencies:**

```bash
git clone <repo>
cd ThornC2
npm install
```

**4. Set up Python virtual environment:**

```bash
python3 -m venv .thorn
source .thorn/bin/activate
pip install -r requirements.txt
```

Create `.env` in the project root:

```env
API_KEY=<random-string>      # bootstrap admin key
SOCKET_KEY=<random-string>   # socket.io auth token
```

Generate strong values with:

```bash
node -e "const {randomBytes}=require('crypto'); console.log(randomBytes(32).toString('hex'))"
```

Start the API:

```bash
node index.js
```

Connect the CLI:

```bash
python3 thorn.py
thorn » config http://localhost:1337 <API_KEY>
```

---

## Quick Start (Operator — CLI Only)

If the C2 server is already running and you just need to connect as an operator, you only need Python.

**Requirements:** Python 3.8+

```bash
git clone <repo>
cd ThornC2
python3 -m venv .thorn
source .thorn/bin/activate
pip install -r requirements.txt
python3 thorn.py
```

Connect to the server:

```
thorn » config https://myc2domain.com <your-api-key>
```

Your admin gives you an API key via `useradd <you>` on their end. Once connected:

```
rats                          list active implants
rats <imp_id>                 filter by implant ID
rat <rat_id>                  select a rat to task
task <rat_id> shell_exec      queue a task (tab-complete for module names)
output <task_id>              retrieve task output
tasks                         show pending/complete tasks for selected rat
```

Interact with a rat:

```
thorn » rat abc123
thorn [abc123] » task abc123 shell_exec
  command: whoami
thorn [abc123] » output <task_id>
```

Open an interactive reverse shell (if the station is running and the implant supports TCP relay):

```
thorn » shell <station-host>:<relay-port>
```

View engagement log and export a report:

```
thorn » log
thorn » report
```

---

## Production Deployment (Caddy + TLS)

Caddy terminates TLS and reverse-proxies to the Node API. A custom build with the Gandi DNS plugin is required for wildcard certificate issuance.

**1. Build the Caddy image:**

```bash
docker build -t caddy-gandi .
```

The Dockerfile pins `caddy:2.8.4` and `github.com/caddy-dns/gandi@v1.0.3` — the last combination compatible with Go 1.23.

**2. Configure the Caddyfile:**

Edit `Caddyfile` and replace the placeholder values:

```
myc2domain.com *.myc2domain.com {
    tls {
        dns gandi <your-gandi-api-key>
    }
    import proxy_upstream
}
```

**3. Start Caddy:**

```bash
docker run --network=host \
  -v $PWD/Caddyfile:/etc/caddy/Caddyfile \
  -v caddy_data:/data \
  caddy-gandi
```

`--network=host` is required so Caddy can reach Node on `localhost:1337`. Port 443 binds directly to the host. Port 80 is not used (DNS challenge handles cert issuance; HTTP redirect is disabled).

**4. Start the API and connect:**

```bash
node index.js
python3 thorn.py
thorn » config https://myc2domain.com <API_KEY>
```

---

## Multi-User Mode

Each operator gets their own API key. The bootstrap `API_KEY` from `.env` always has full admin access.

```
useradd alice             create operator, prints API key once
userdel alice             delete operator
users                     list operators and their implant access
grant alice TargetOp      give alice access to rats from implant ID TargetOp
revoke alice TargetOp     remove access
```

Alice connects with:

```
thorn » config https://myc2domain.com <alice-api-key>
```

Operators without a grant for a given implant ID cannot see, task, or delete its rats.

Each operator can configure their own Telegram notifications:

```
thorn » telegram <bot_token> <chat_id>    enable — notified on new rat check-ins you can access
thorn » telegram off                      disable
```

---

## Building Payloads

Rust implants and stagers target Windows x64. Install the cross-compilation toolchain:

```bash
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
source ~/.cargo/env
rustup target add x86_64-pc-windows-gnu
sudo apt install mingw-w64
```

> **Cross-compilation:** ThornLDR is built from source using the same MinGW toolchain. No external tools or Docker required.

Compile jobs run on the C2 server in the background — you get a pop-up notification when done and artifacts are downloaded to `backdoors/` automatically.

From the CLI:

```
build config                  set AES key, IV, station URL, C2 URL, relay port, filenames, implant ID
build implant <language>      build implant  (rust: queued on server; python/powershell: assembled locally)
build stager <language>       build stager   (rust: queued on server)
build station                 assemble station from component snippets
build zip                     queue full pipeline + ZIP packaging on server
build jscript                 generate obfuscated JScript stager  (local)
build lnk                     generate LNK phishing shortcut  (local)
build thornldr                recompile ThornLDR stub (clears cache)
build encrypt <file>          AES-encrypt a shellcode file for shellcode_load
build deliver                 push stager to active rat via PowerShell
```

`build config` prompts for several fields:
- **Implant URL** — what the implant beacons to (the station's HTTP address)
- **C2 URL** — what the station calls back to (the Thorn API address)
- **Relay port** — TCP port on the station for reverse shell sessions (default `4444`)
- **Cover redirect** — URL non-beacon traffic is 301'd to (default `https://www.microsoft.com`)

---

## DNS Channel

The DNS TXT channel tunnels C2 traffic through TXT record queries. Setup requires delegating a subdomain's NS record to your server:

```
c2.example.com.      NS   ns1.c2.example.com.
ns1.c2.example.com.  A    <your-c2-ip>
```

Install the extra dependency, generate the station, and build the implant with the DNS TXT channel selected at the component picker:

```bash
pip install dnslib
```

```
build config                  set Station base URL → c2.example.com
build station                 select Python station, DNS TXT channel, enter domain + Thorn API URL
build implant rust            select DNS TXT channel at component picker
sudo python3 backdoors/stations/station_python_<ts>.py
```

---

## Component System

Payloads are assembled from components in `code_snippets/implants_and_stations/`. Each component is a directory containing a `manifest.js` and a source file.

**Implant assembly order:** `config → crypto → channel → sleep → evasion → execution → main`

**Station assembly order:** `station_crypto → station_channel`

Adding a new component means creating a new directory. The assembler picks it up automatically and presents it as a selectable option at build time. Selecting `None` for a slot skips that component.

**Available channels:**

| Channel | Transport | Implant | Station |
|---------|-----------|---------|---------|
| `http_winhttp` | HTTP | Rust | Python |
| `dns_txt` | DNS TXT | Rust | Python |

The HTTP Python station also starts a TCP relay listener on a configurable port. Use `shell [host:port]` from the CLI to open an interactive reverse shell session through it.

**Available evasion components:**

| Component | Technique |
|-----------|-----------|
| `none` | Stub — no evasion |
| `amsi_etw_ntdll` | ETW patch + NTDLL unhook via disk mapping |
| `amsi_etw_patch` | AMSI OpenSession patch + ETW patch |
| `ntdll_unhook` | NTDLL unhook via disk mapping only |
| `anti_debug` | Debugger and hardware breakpoint detection |
| `anti_sandbox_hammer` | I/O and CPU anti-sandbox timing |
| `block_dll_policy` | Block non-Microsoft DLL injection |
| `self_delete` | Delete the implant binary on execution |

---

## Module System

Modules extend what tasks the API can dispatch. They live in `code_snippets/modules/<task_type>/<name>/` and consist of a `manifest.js` and a `TaskHandler.js`.

Run `reload` in the CLI to pick up new modules without restarting the server.

---

## Disclaimer

For authorized security testing and research only.
