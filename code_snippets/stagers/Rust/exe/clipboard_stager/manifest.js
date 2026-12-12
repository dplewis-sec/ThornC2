const manifest = {
  "title": "Rust PE Stager \u2014 Clipboard (ClickFix delivery)",
  "file_type": "exe",
  "payload_type": "Rust",
  "author": "ph3eds",
  "description": "Light stager for ClickFix delivery. Reads the clipboard text, finds the THORNPLB magic, base64-decodes the trailing blob, AES-256-CBC decrypts it to shellcode, then executes inline (RW alloc -> copy -> RX). No network fetch \u2014 the payload arrives via the clipboard. Only writes to disk if the magic prefix is present, so a non-payload clipboard never produces a file.",
  "mitre": [],
  "references": [],
  "parameters": [],
  "cargo_deps": {
    "aes": "0.8",
    "cbc": "0.1",
    "base64": "0.22",
    "windows": {
      "version": "0.58",
      "features": [
        "Win32_Foundation",
        "Win32_System_LibraryLoader"
      ]
    }
  }
}
export { manifest }
