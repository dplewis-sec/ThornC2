const manifest = {
  "title": "PowerShell (In-Process CLR)",
  "component_type": "execution",
  "author": "ph3eds",
  "description": "Runs operator commands via a hosted CLR in the implant process using rustclr. No powershell.exe child process is spawned. Before each command, disables AMSI via CLR reflection (amsiInitFailed=true) without touching amsi.dll bytes — avoids AmsiRegistrationProtection. Pair with the 'ETW Patch + NTDLL Unhook' evasion component.",
  "mitre": [
    "T1059.001",
    "T1055"
  ],
  "references": [
    "https://attack.mitre.org/techniques/T1059/001/",
    "https://github.com/joaoviictorti/rustclr"
  ],
  "parameters": [],
  "cargo_deps": {
    "rustclr": "0.3.4",
    "base64": "0.22"
  }
}
export { manifest }
