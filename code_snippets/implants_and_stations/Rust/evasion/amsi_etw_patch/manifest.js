const manifest = {
  "title": "AMSI + ETW Patch",
  "component_type": "evasion",
  "author": "ph3eds",
  "description": "Patches AMSI (AmsiScanBuffer je→jne) and ETW (EtwEventWrite xor eax,eax; ret) in-process at startup. Silences both scan and telemetry hooks before the beacon loop begins.",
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
        "Win32_System_LibraryLoader",
        "Win32_System_Memory"
      ]
    }
  }
}
export { manifest }
