const manifest = {
  "title": "Remote Module Stomp (xpsservices.dll .text)",
  "component_type": "stager_inject",
  "description": "Force-loads C:\\Windows\\System32\\xpsservices.dll into the target via a remote LoadLibraryA thread, locates it with a toolhelp module snapshot, then NtProtectVirtualMemory + NtWriteVirtualMemory the shellcode directly over the DLL's .text section and starts a thread at that address. The thread runs from MEM_IMAGE memory backed by a signed Microsoft DLL on disk — no unbacked RX region ever appears in the victim, defeating memory scanners that key on freshly-mapped executable sections.",
  "cargo_deps": {}
}
export { manifest }
