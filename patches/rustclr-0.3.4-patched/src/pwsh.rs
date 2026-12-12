use alloc::{format, string::String, vec};
use obfstr::obfstr as s;

use crate::error::{ClrError, Result};
use crate::com::{_Assembly, _Type};
use crate::string::ComString;
use crate::{Invocation, RustClrEnv};
use crate::variant::{Variant, create_safe_args};
use windows_sys::Win32::System::Variant::VARIANT;

/// Maximum accepted script size for a single execute() call. Scripts above
/// this bound return an error instead of risking a hang inside the hosted
/// CLR runspace (observed with very large scripts such as Invoke-Mimikatz
/// ~2.2 MB, which spin the runspace long enough to look like a deadlock).
const MAX_SCRIPT_BYTES: usize = 1_500_000;

/// Provides a persistent interface for executing PowerShell commands.
///
/// One Runspace is created and opened in [`PowerShell::new`] and reused for
/// every [`PowerShell::execute`] call. Pipelines are single-use, so a fresh
/// pipeline is created per invocation. The runspace is closed on drop.
///
/// # Example
///
/// ```
/// let pwsh = PowerShell::new()?;
/// let out = pwsh.execute("whoami")?;
/// print!("Output: {}", out);
/// ```
pub struct PowerShell {
    /// The loaded .NET automation assembly.
    automation: _Assembly,

    /// CLR environment used to host the .NET runtime.
    clr: RustClrEnv,

    /// Optional hook called immediately before Pipeline.Invoke().
    pre_invoke: Option<fn()>,

    /// Persistent runspace created in new() and reused across execute() calls.
    runspace: VARIANT,

    /// Resolved `System.Management.Automation.Runspaces.Runspace` type.
    runspace_type: _Type,
}

impl PowerShell {
    /// Creates a new `PowerShell` with a persistent runspace.
    pub fn new() -> Result<Self> {
        // Initialize .NET runtime (v4.0).
        let clr = RustClrEnv::new(None)?;

        // Load `mscorlib` and resolve `System.Reflection.Assembly`.
        let mscorlib = clr.app_domain.get_assembly(s!("mscorlib"))?;
        let reflection_assembly = mscorlib.resolve_type(s!("System.Reflection.Assembly"))?;

        // Resolve and invoke `LoadWithPartialName` method.
        let load_partial_name = reflection_assembly.method_signature(s!(
            "System.Reflection.Assembly LoadWithPartialName(System.String)"
        ))?;
        let param = create_safe_args(vec![s!("System.Management.Automation").to_variant()])?;
        let result = load_partial_name.invoke(None, Some(param))?;

        // Convert result to `_Assembly`.
        let automation =
            _Assembly::from_raw(unsafe { result.Anonymous.Anonymous.Anonymous.byref })?;

        // Create and open one persistent runspace.
        let runspace_factory = automation.resolve_type(
            s!("System.Management.Automation.Runspaces.RunspaceFactory"),
        )?;
        let create_runspace = runspace_factory.method_signature(s!(
            "System.Management.Automation.Runspaces.Runspace CreateRunspace()"
        ))?;
        let runspace = create_runspace.invoke(None, None)?;

        let runspace_type = automation.resolve_type(
            s!("System.Management.Automation.Runspaces.Runspace"),
        )?;
        runspace_type.invoke(
            s!("Open"),
            Some(runspace),
            None,
            Invocation::Instance,
        )?;

        Ok(Self {
            automation,
            clr,
            pre_invoke: None,
            runspace,
            runspace_type,
        })
    }

    /// Register a hook that runs immediately before Pipeline.Invoke().
    pub fn set_pre_invoke(&mut self, hook: fn()) {
        self.pre_invoke = Some(hook);
    }

    /// Executes a PowerShell command and returns its output as a string.
    ///
    /// Reuses the persistent runspace; creates a fresh pipeline per call.
    /// Returns a clear error if the script exceeds [`MAX_SCRIPT_BYTES`].
    pub fn execute(&self, command: &str) -> Result<String> {
        if command.len() > MAX_SCRIPT_BYTES {
            return Err(ClrError::Msg("script too large for single runspace invoke"));
        }

        // Create a fresh pipeline against the persistent runspace.
        let create_pipeline = self.runspace_type.method_signature(s!(
            "System.Management.Automation.Runspaces.Pipeline CreatePipeline()"
        ))?;
        let pipe = create_pipeline.invoke(Some(self.runspace), None)?;

        let pipeline = self.automation.resolve_type(
            s!("System.Management.Automation.Runspaces.Pipeline"),
        )?;
        let get_command = pipeline.invoke(
            s!("get_Commands"),
            Some(pipe),
            None,
            Invocation::Instance,
        )?;

        let cmd = vec![format!(
            "[Console]::Write((& {{{}}} | {}))",
            command,
            s!("Out-String"),
        ).to_variant()];
        let command_collection = self.automation.resolve_type(
            s!("System.Management.Automation.Runspaces.CommandCollection"),
        )?;
        let add_script = command_collection.method_signature(s!(
            "Void AddScript(System.String)"
        ))?;

        add_script.invoke(Some(get_command), Some(create_safe_args(cmd)?))?;

        // Redirect Console.Out to a StringWriter so [Console]::Write
        // output lands somewhere we can read.
        let mscorlib = self.clr.app_domain.get_assembly(s!("mscorlib"))?;
        let console = mscorlib.resolve_type(s!("System.Console"))?;
        let string_writer = mscorlib.create_instance(s!("System.IO.StringWriter"))?;

        let original_out = console.invoke(
            s!("get_Out"), None, None, Invocation::Static,
        )?;

        console.invoke(
            s!("SetOut"), None, Some(vec![string_writer]), Invocation::Static,
        )?;

        // Re-arm hardware breakpoint right before invoke.
        if let Some(hook) = self.pre_invoke { hook(); }

        let invoke_err = pipeline.invoke(
            s!("Invoke"),
            Some(pipe),
            None,
            Invocation::Instance,
        ).err();

        // Read captured output from the StringWriter.
        let sw_type = mscorlib.resolve_type(s!("System.IO.StringWriter"))?;
        let to_string = sw_type.method(s!("ToString"))?;
        let output = to_string.invoke(Some(string_writer), None)?;

        // Restore original Console.Out.
        console.invoke(
            s!("SetOut"), None, Some(vec![original_out]), Invocation::Static,
        )?;

        if let Some(e) = invoke_err {
            return Err(e);
        }

        Ok(unsafe {
            output
                .Anonymous
                .Anonymous
                .Anonymous
                .bstrVal
                .to_string()
        })
    }
}

impl Drop for PowerShell {
    fn drop(&mut self) {
        // Close the persistent runspace. Best-effort — ignore errors.
        let _ = self.runspace_type.invoke(
            s!("Close"),
            Some(self.runspace),
            None,
            Invocation::Instance,
        );
    }
}

#[cfg(test)]
mod tests {
    use crate::error::Result;
    use super::PowerShell;

    #[test]
    fn test_powershell() -> Result<()> {
        let pwsh = PowerShell::new()?;
        let output = pwsh.execute("whoami /all")?;
        assert!(
            output.contains("\\")
                || output.contains("User")
                || output.contains("Account")
                || output.contains("Authority"),
            "whoami output does not look valid: {output}"
        );

        Ok(())
    }
}
