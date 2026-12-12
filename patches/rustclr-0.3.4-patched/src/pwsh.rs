use alloc::{format, string::String, vec};
use obfstr::obfstr as s;

use crate::error::Result;
use crate::com::_Assembly;
use crate::string::ComString;
use crate::{Invocation, RustClrEnv};
use crate::variant::{Variant, create_safe_args};

/// Provides a persistent interface for executing PowerShell commands.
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
}

impl PowerShell {
    /// Creates a new `PowerShell`.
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

        let ps = Self { automation, clr, pre_invoke: None };
        Ok(ps)
    }

    /// Register a hook that runs immediately before Pipeline.Invoke().
    pub fn set_pre_invoke(&mut self, hook: fn()) {
        self.pre_invoke = Some(hook);
    }

    /// Executes a PowerShell command and returns its output as a string.
    pub fn execute(&self, command: &str) -> Result<String> {
        let runspace_factory = self.automation.resolve_type(
            s!("System.Management.Automation.Runspaces.RunspaceFactory")
        )?;
        let create_runspace = runspace_factory.method_signature(s!(
            "System.Management.Automation.Runspaces.Runspace CreateRunspace()"
        ))?;
        let runspace = create_runspace.invoke(None, None)?;

        let assembly_runspace = self.automation.resolve_type(
            s!("System.Management.Automation.Runspaces.Runspace"),
        )?;
        assembly_runspace.invoke(
            s!("Open"),
            Some(runspace),
            None,
            Invocation::Instance,
        )?;

        let create_pipeline = assembly_runspace.method_signature(s!(
            "System.Management.Automation.Runspaces.Pipeline CreatePipeline()"
        ))?;
        let pipe = create_pipeline.invoke(Some(runspace), None)?;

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

        // Close runspace.
        assembly_runspace.invoke(
            s!("Close"),
            Some(runspace),
            None,
            Invocation::Instance,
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
