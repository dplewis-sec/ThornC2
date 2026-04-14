const manifest = {
  "title": "ETW Bypass (Hardware Breakpoint)",
  "component_type": "evasion",
  "author": "ph3eds",
  "description": "Suppresses ETW telemetry by setting a hardware breakpoint (DR0) on EtwEventWrite and handling the resulting single-step exception via a Vectored Exception Handler that returns STATUS_SUCCESS without executing the function. No bytes are patched in ntdll, so PE-Sieve and Moneta see no function hooks or modified code. Pair with ntdll_unhook to remove EDR hooks first.",
  "mitre": [
    "T1562.006"
  ],
  "references": [
    "https://attack.mitre.org/techniques/T1562/006/"
  ],
  "parameters": [],
  "cargo_deps": {
    "windows": {
      "version": "0.58",
      "features": [
        "Win32_Foundation",
        "Win32_System_Diagnostics_Debug",
        "Win32_System_LibraryLoader",
        "Win32_System_Threading"
      ]
    }
  }
}
export { manifest }
