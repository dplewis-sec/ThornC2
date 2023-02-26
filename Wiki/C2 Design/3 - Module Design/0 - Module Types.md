## Module Types
Modules are sets of instructions for the implant to execute. While implants have bare minimum capabilities built-in, Modules allow us to specify instructions to perform more useful tasks. As mentioned in the section on Agent design, our modules should deliver instructions to Agents in one of serveral formats:

- Operating System Commands -Requires access to cmd.exe, bash, zsh, etc.
- Compiled Code - Requires correct chip architecture/instruction set.
	- Portable Excutables
		- PE - Windows
		- ELF - Linux
	- Shellcode
- Intermediate Language - Requires correct "Runtime" to process instructions.
	- .NET Assemblies
	- "Compiled" Java
- Script Blocks - Requires correct script interpreter to be installed.
	- PowerShell, JScript, VBScript, Python, Ruby, Etc.

These module types cover every common way to represent machine instuctions as code. Therefore, we should be able to construct Implants that are capable of executing any kind of tradecraft in the target environment. To keep implant design as simple as possible, each Implant should specialize in executing a single type of Module.

However, notice the limitations of each type. For instance, to run some Implant that executes Java .jar files, we would need to have Java installed on the target device. In some cases, it is possible to use a Stager, or an existing Implant to install a required Runtime or script interpreter. This technique is known as Bring Your Own Interpreter, and was coined by [Marcello Salvati](https://twitter.com/byt3bl33d3r) in 2019 based on his research developing the [SILENTTRINITY](https://github.com/byt3bl33d3r/SILENTTRINITY) C2 Framework. This technique can be used to build some interesting cross-platforrm Implants. Like, if you used PowerShell to load [IronRuby](http://ironruby.net/) in memory on a Windows host, and deliver some of our demo Implants from this writeup.

In the Rizzo framework, each RAT is designed to process instructions in only one of these instruction types. However, we can always use an existing RAT to spawn another RAT that implements a different instruction type. We can also mix implementation laguages and instuction types. For example, have a RAT written in JScript that executes PowerShell scripts through MSBuild, or a PowerShell RAT that executes .NET assemblies.