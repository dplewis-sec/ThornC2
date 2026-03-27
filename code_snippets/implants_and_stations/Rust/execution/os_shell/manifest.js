const manifest = {
  "title": "OS Shell (cmd.exe)",
  "component_type": "execution",
  "author": "ph3eds",
  "description": "Executes commands via cmd.exe /c, capturing combined stdout/stderr. CREATE_NO_WINDOW suppresses console visibility.",
  "mitre": [
    "T1059.003"
  ],
  "references": [
    "https://attack.mitre.org/techniques/T1059/003/"
  ],
  "parameters": [],
  "cargo_deps": {}
}
export { manifest }
