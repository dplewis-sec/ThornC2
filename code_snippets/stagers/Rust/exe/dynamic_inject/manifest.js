const manifest = {
  "title": "Rust PE Stager \u2014 Dynamic Inject Target Selection",
  "file_type": "exe",
  "payload_type": "Rust",
  "author": "ph3eds",
  "description": "Enumerates running processes at runtime and selects the best injection target from a priority-ordered candidate list baked into the config at build time. Filters candidates by session (same logon session), architecture (x64 only), and open access. Falls back to spawning a fresh instance of the first available candidate under System32 if no suitable running process is found. Spoofs the parent PID of any spawned process using CreateProcessW + PROC_THREAD_ATTRIBUTE_PARENT_PROCESS. Injects via VirtualAllocEx \u2192 WriteProcessMemory \u2192 VirtualProtect(RX) \u2192 CreateRemoteThread. Never RWX.",
  "mitre": [
    "T1055.003",
    "T1134.004",
    "T1057"
  ],
  "references": [],
  "parameters": [],
  "cargo_deps": {
    "aes": "0.8",
    "cbc": "0.1",
    "windows": {
      "version": "0.58",
      "features": [
        "Win32_Foundation",
        "Win32_System_Diagnostics_ToolHelp",
        "Win32_System_LibraryLoader",
        "Win32_System_Threading"
      ]
    }
  }
}
export { manifest }
