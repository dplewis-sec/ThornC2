// evasion.rs — Anti-debug checks
//
// Three checks run at startup:
//   1. IsDebuggerPresent API
//   2. PEB BeingDebugged flag (catches some API-level spoofs)
//   3. Hardware breakpoint registers Dr0-Dr3 via GetThreadContext
//
// Any positive detection causes a clean silent exit. The sysinfo process-
// list approach was intentionally omitted — it adds a large dependency and
// is trivially bypassed by renaming the debugger binary.

use windows::Win32::System::Diagnostics::Debug::{
    GetThreadContext, IsDebuggerPresent, CONTEXT, CONTEXT_DEBUG_REGISTERS_AMD64,
};
use windows::Win32::System::Threading::{GetCurrentProcess, GetCurrentThread, PEB};

pub fn evade() {
    if debugger_detected() {
        std::process::exit(0);
    }
}

fn debugger_detected() -> bool {
    unsafe {
        // Check 1: IsDebuggerPresent
        if IsDebuggerPresent().as_bool() {
            return true;
        }

        // Check 2: PEB BeingDebugged
        if peb_being_debugged() {
            return true;
        }

        // Check 3: Hardware breakpoints in Dr0-Dr3
        if hardware_breakpoints_set() {
            return true;
        }
    }
    false
}

#[inline(always)]
unsafe fn peb_being_debugged() -> bool {
    let peb = read_peb();
    (*peb).BeingDebugged != 0
}

unsafe fn hardware_breakpoints_set() -> bool {
    let mut ctx = CONTEXT {
        ContextFlags: CONTEXT_DEBUG_REGISTERS_AMD64,
        ..Default::default()
    };
    if GetThreadContext(GetCurrentThread(), &mut ctx).is_err() {
        return false;
    }
    ctx.Dr0 != 0 || ctx.Dr1 != 0 || ctx.Dr2 != 0 || ctx.Dr3 != 0
}

#[inline(always)]
#[cfg(target_arch = "x86_64")]
unsafe fn read_peb() -> *const PEB {
    let out: u64;
    core::arch::asm!(
        "mov {}, gs:[0x60]",
        lateout(reg) out,
        options(nostack, pure, readonly),
    );
    out as *const PEB
}

#[inline(always)]
#[cfg(target_arch = "x86")]
unsafe fn read_peb() -> *const PEB {
    let out: u32;
    core::arch::asm!(
        "mov {:e}, fs:[0x30]",
        lateout(reg) out,
        options(nostack, pure, readonly),
    );
    out as *const PEB
}
