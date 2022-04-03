## Module Components
Each module is comprised of 4 key components:

- Module Template - The actual code that implements the module's instruction set.
- Manifest - A JSON object describing the module and any parameters.
- Builder - A function used to build our payload based on the Module Template.
- Parser - A function used to process output data.

Module Templates should include placeholders for any required parameters. The Manifest servers as documentation for the Module, and allows operators to understand how to use the module and dynamically generate a form for required parameters. 

The Builder function is used to fill out required parameters with supplied values, and perform any additional build steps to convert the Template code into a functional payload. For Script Block Module types, this might just be a simple find and replace function. The Builder function may also include build steps to do things like code obfuscation, or compile a PE or .NET assembly as the instruction payload.

The Parser function will be called by the C2 Server when the module completes execution. This allows operators to perform data processing on Module output. For example, parsing credentials from a Mimikatz dump, or writing a screen capture to an image file in the C2 logs. The Parser can also be used to simplify and minimize Module Template code. For example, writing a module to collect Kerberos TGS tickets and simply Base64 encoding them, and then using the Parser function to decode each ticket from the output and convert them into Hashcat crackable Kerberoast format.

In most cases, Builder and Parser functions will be minimal, but offer an opportunity to apply special processing requirements on Module inputs and outputs when needed.