// ppid_spoof.rs
// Finds a target process by name and returns its PID.
// This PID is later used as the spoofed parent when spawning
// a sacrificial process, making our process tree look benign.

use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32First, Process32Next,
    PROCESSENTRY32, TH32CS_SNAPPROCESS,
};
use windows::Win32::Foundation::CloseHandle;

/// Walk the process list and return the PID of the first process
/// whose name matches `target` (case-insensitive).
pub fn find_pid(target: &str) -> Option<u32> {
    unsafe {
        // Snapshot of all running processes
        let snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0).ok()?;

        let mut entry = PROCESSENTRY32 {
            dwSize: std::mem::size_of::<PROCESSENTRY32>() as u32,
            ..Default::default()
        };

        // Walk the snapshot
        if Process32First(snapshot, &mut entry).is_ok() {
            loop {
                // szExeFile is a null-terminated byte array — convert to str
                let name = std::ffi::CStr::from_ptr(entry.szExeFile.as_ptr() as *const i8)
                    .to_string_lossy();

                if name.to_lowercase() == target.to_lowercase() {
                    let pid = entry.th32ProcessID;
                    let _ = CloseHandle(snapshot);
                    return Some(pid);
                }

                if Process32Next(snapshot, &mut entry).is_err() {
                    break;
                }
            }
        }

        let _ = CloseHandle(snapshot);
        None
    }
}
