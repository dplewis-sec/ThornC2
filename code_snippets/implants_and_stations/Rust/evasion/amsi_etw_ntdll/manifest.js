const manifest = {
  "title": "ETW Patch + NTDLL Unhook",
  "component_type": "evasion",
  "author": "ph3eds",
  "description": "ETW patch + NTDLL unhook via disk mapping. Patches EtwEventWrite (xor eax,eax; ret) and overwrites ntdll .text with a clean copy from disk to remove EDR hooks. NTDLL is unhooked first so the ETW patch goes through clean ntdll. Pair with powershell_clr which handles AMSI at the CLR reflection layer.",
  "mitre": [
    "T1562.001",
    "T1562.006"
  ],
  "references": [
    "https://attack.mitre.org/techniques/T1562/001/",
    "https://attack.mitre.org/techniques/T1562/006/"
  ],
  "parameters": [],
  "cargo_deps": {
    "windows": {
      "version": "0.58",
      "features": [
        "Win32_Foundation",
        "Win32_Security",
        "Win32_Storage_FileSystem",
        "Win32_System_Diagnostics_Debug",
        "Win32_System_LibraryLoader",
        "Win32_System_Memory",
        "Win32_System_SystemInformation",
        "Win32_System_SystemServices"
      ]
    }
  }
}
export { manifest }
