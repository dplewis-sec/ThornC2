const manifest = {
  "title": "Spawn + Stomp (child RuntimeBroker + xpsservices.dll .text)",
  "component_type": "stager_inject",
  "description": "Spawns RuntimeBroker.exe CREATE_SUSPENDED as a child of the stager, force-loads xpsservices.dll into it, then stomps the DLL's .text section with shellcode and kicks a thread. Because the target IS a child process, Elastic's 'Process Memory Write to a Non Child Process' behavioral rule does not fire. Because the shellcode lands in MEM_IMAGE memory backed by xpsservices.dll on disk, the memory scanner has no unbacked RX region to flag. The suspended main thread is resumed after injection so RuntimeBroker behaves normally as cover.",
  "cargo_deps": {}
}
export { manifest }
