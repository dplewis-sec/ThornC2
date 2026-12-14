const manifest = {
  "title": "AMSI Hardware Breakpoint",
  "component_type": "evasion",
  "author": "ph3eds",
  "description": "Bypasses AMSI via hardware breakpoint on AmsiScanBuffer (DR1 + VEH). NtSetContextThread/NtGetContextThread invoked via DIRECT syscall — SSN extracted from a clean on-disk ntdll, syscall instruction runs in the implant's own .text, never entering ntdll's hooked stubs. amsi.dll resolved with GetModuleHandleA (no LoadLibraryA). No memory patching — invisible to AmsiRegistrationProtection. Coexists with etw_hwbp (DR0). Pair with powershell_clr execution component.",
  "mitre": [
    "T1562.001"
  ],
  "references": [
    "https://attack.mitre.org/techniques/T1562/001/"
  ],
  "parameters": [],
  "cargo_deps": {
    "windows": {
      "version": "0.58",
      "features": [
        "Win32_Foundation",
        "Win32_Storage_FileSystem",
        "Win32_System_Diagnostics_ToolHelp",
        "Win32_System_LibraryLoader",
        "Win32_System_Memory",
        "Win32_System_Threading"
      ]
    }
  }
}
export { manifest }
