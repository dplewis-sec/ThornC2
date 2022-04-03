## Entry Points
As noted in the Implant Design section, Modules should be treated as a fully packaged, parameterized instruction. The RAT is expected to simply execute the payload, and return the result. For Script Block type Modules, this means you should include code to invoke the Module's entry point. For example, if you want to use a PowerShell module like Invoke-Kerberoast, then you will need to include the Invoke-Kerberoast function code, and a line at the end of the Module Template to run the desired command:

```powershell
function Invoke-Kerberoast {
<#
Kerberoast Library...
#>
}
Invoke-Kerberoast -Domain {{DOMAIN}} -OutputFormat {{HASH_FORMAT}} | fl
```

The Builder function would replace the {{DOMAIN}} and {{HASH_FORMAT}} placeholders with operator-supplied data, and deliver an instruction payload to the RAT that can be immediately executed, without the RAT performing any sort of parameter handling.

Similarly, for compiled payloads, shellcode, and .NET assemblies, we structure the code to have an entry point like main() that will return a string as the result. The RAT calls the same entry point on every instuction payload it recieves and returns the result. For common offensive security libraries, like Seatbelt and other Ghostpack libraries, this may require carving out just the neccessary code for a particular desired instruction. Overall, this ensures that we only deploy code that we need to the target. So while it may take some refactoring of others' code, it limits the likelyhood that an AV/EDR will signature a portion of the payload that we don't even need. 