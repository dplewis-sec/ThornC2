// sleep.rs
// Evasive sleep: WaitForSingleObject(NtCurrentProcess, millis).
//
// Why not Sleep() / thread::sleep():
//   Hunt-Sleeping-Beacons and similar tools key on the NtDelayExecution
//   wait state that underlies Sleep/SleepEx.  Waiting on a process handle
//   produces a different wait reason and is not flagged by that heuristic.
//
// All functions resolved at runtime via GetProcAddress to keep them out of
// the import table.

use std::ffi::c_void;

use windows::core::s;
use windows::Win32::System::LibraryLoader::{GetModuleHandleA, GetProcAddress};

type FnWaitForSingleObject = unsafe extern "system" fn(usize, u32) -> u32;
type FnGetCurrentProcess   = unsafe extern "system" fn() -> usize;

unsafe fn resolve(module: usize, name: *const u8) -> usize {
    use windows::Win32::Foundation::HMODULE;
    use windows::core::PCSTR;
    GetProcAddress(HMODULE(module as *mut c_void), PCSTR(name))
        .map(|f| f as usize)
        .unwrap_or(0)
}

pub unsafe fn obf_sleep(millis: u32) {
    let k32 = match GetModuleHandleA(s!("kernel32")) {
        Ok(h)  => h.0 as usize,
        Err(_) => {
            std::thread::sleep(std::time::Duration::from_millis(millis as u64));
            return;
        }
    };

    macro_rules! sym {
        ($name:literal) => {{
            let a = resolve(k32, concat!($name, "\0").as_ptr() as *const u8);
            if a == 0 {
                std::thread::sleep(std::time::Duration::from_millis(millis as u64));
                return;
            }
            a
        }};
    }

    let fn_wfso: FnWaitForSingleObject = std::mem::transmute(sym!("WaitForSingleObject"));
    let fn_gcp:  FnGetCurrentProcess   = std::mem::transmute(sym!("GetCurrentProcess"));

    fn_wfso(fn_gcp(), millis);
}
