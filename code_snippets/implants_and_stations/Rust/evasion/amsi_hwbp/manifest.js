const manifest = {
  "title": "AMSI Patch (Direct Syscall)",
  "component_type": "evasion",
  "author": "ph3eds",
  "description": "Bypasses AMSI by patching the first bytes of AmsiScanBuffer with a stub that sets *AMSI_RESULT = AMSI_RESULT_CLEAN and returns S_OK. NtProtectVirtualMemory invoked via DIRECT syscall — SSN extracted from a clean on-disk ntdll, syscall instruction runs in the implant's own .text, never entering ntdll's hooked stub. amsi.dll resolved with GetModuleHandleA (no LoadLibraryA). Process-global (works regardless of which thread AMSI scans on), idempotent. Pair with powershell_clr execution component.",
  "mitre": [
    "T1562.001"
  ],
  "references": [
    10|    "https://attack.mitre.org/techniques/T1562/001/"
  ],
  "parameters": [],
  "cargo_deps": {
    "windows": {
      "version": "0.58",
      "features": [
        "Win32_Foundation",
        "Win32_Storage_FileSystem",
        "Win32_System_LibraryLoader",
        "Win32_System_Memory"
      ]
    }
  }
}
export { manifest }
