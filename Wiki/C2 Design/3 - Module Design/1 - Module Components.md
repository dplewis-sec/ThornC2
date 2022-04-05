## Module Components
Each module is comprised of 4 key components:

- Module Template - The actual code that implements the module's instruction set.
- Manifest - A JSON object describing the module and any parameters.
- TaskHandler - Class that contains three key functional units:
	- getTask - A function used to build the instruction payload based on the Module Template and operator supplied parameters.
	- taskIO - A function used to process output data on a task-by-task basis.
	- Instance Variables - Any data that must persist across multiple callbacks from the same task.

Module Templates should include placeholders for any required parameters. The Manifest serves as documentation for the Module, and allows operators to understand how to use the module and dynamically generate a form for required parameters.

The getTask function is used to fill out required parameters with supplied values, and perform any additional build steps to convert the Module Template code into a functional payload. For Script Block Module types, this might just be a simple find and replace function. The getTask function may also include build steps to do things like code obfuscation, or compile a PE or .NET assembly as the instruction payload.

The taskIO function will be called by the C2 Server when RAT sends data back from a task. This allows operators to apply any Module-specific processing to task data. For example, parsing credentials from a Mimikatz dump, or writing a screen capture to an image file in the C2 logs. The taskIO function can also be used to simplify and minimize Module Template code. For example, writing a module to collect Kerberos TGS tickets and simply Base64 encode them, and then using the taskIO function on the C2 Server side to decode each ticket from the output and convert them into Hashcat crackable Kerberoast format.

In most cases, getTask and taskIO functions will be minimal, but offer an opportunity to apply special processing requirements on Module inputs and outputs when needed.

By creating a TaskHandler object for each running task, we can define Instance Variables that keep track of data in memory, while the task is still sending and recieving data. For instance, a Module that downloads a file from a RAT through a series of taskIO callbacks will need to have an Instance Variable to keep track of an open handle on a writeable file stream. When a task is complete, these Intance Variables are destroyed along with the TaskHandler that was managing the particular task.