const manifest = {
  "title": "Evasive Sleep (WaitForSingleObject)",
  "component_type": "sleep",
  "author": "ph3eds",
  "description": "Sleeps via WaitForSingleObject(GetCurrentProcess(), millis) resolved at runtime through GetProcAddress. Avoids NtDelayExecution wait state flagged by Hunt-Sleeping-Beacons. Falls back to thread::sleep if resolution fails.",
  "mitre": [
    "T1497.003"
  ],
  "references": [
    "https://attack.mitre.org/techniques/T1497/003/",
    "https://github.com/thefLink/Hunt-Sleeping-Beacons"
  ],
  "parameters": [],
  "cargo_deps": {
    "windows": {
      "version": "0.58",
      "features": [
        "Win32_Foundation",
        "Win32_System_Threading"
      ]
    }
  }
}
export { manifest }
