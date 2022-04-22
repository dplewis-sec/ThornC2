## Common Stagers
Hackers tend to go back to the same few methods of obtaining code execution again and again.

Why?

Because they work!

Here's a quick list of some all-time favorites and why we love them so much:

### HTA
Microsoft thought it was a good idea to allow running Operating System code from inside HTML documents. By adding the right MIME Type to a file, we can instruct Internet Explorer to run it as an application. If the user accepts a single prompt, then our script executes. Also, the script is run by a Microsoft signed binary, MSHTA.EXE, so no need to install anything on the target system.

### JScript
Similar to HTAs, JScript files are run by a Windows scripting executable. They also have an extention of '.JS', which means it is easy to blend in with JavaScript files, that also have '.JS' file extention.

NOTE: JScript != JavaScript != Java... These are all different languages.

### BAT
If they aren't blocked by the proxy, and the target user has CMD access, then why not?

### CLICKONCE
VisualStudio lets you export DotNET projects in a portable and convenient format called clickonce. As the name suggests, the user only needs to accept a single prompt to get code execution. These applications are designed to be deployed from web servers, so they work well for phishing, as long as the target is not using an application whitelisting solution.

### ZIP
Zip files are one of the few dangerous file types that Outlook allows as an attachment by default. Therefore, they can be utilized as a vehicle to smuggle all sorts of other dangerous file types. You can also apply a password to the .ZIP file to prevent automated attachment scanners from accessing the contents of the .ZIP file. Just work the password into the pretext of your phishing emails.

### ISO
This file type, similar to .ZIP, can contain other dangerous files. Up until April 2022, IE and Edge would not apply the "Mark of the Web" [MOTW](https://outflank.nl/blog/2020/03/30/mark-of-the-web-from-a-red-teams-perspective/) to ISO contents. This made ISO files an easy bypass for security controls that block executables based on MOTW. However, ISO files are still in the "Double Click" family of executable types, so they are still just as useful as HTA, JScript, and others.

### PS1
As attackers, we may feel that .PS1 files are really sketchy, but PowerShell has so many legitimate use cases, that you may be surpised how often unsigned .PS1 files are allowed. This falls into a simlar camp as .BAT files. If it's allowed, then why not?

### Macros/Maldocs
Similar to .PS1, many organizations actually use Macros in Office documents for legitimate purposes, and therefore cannot categorically block them. Office documents are also often allowed as email attachments. Despite many attempts to block and sandbox malicious Macro execution, Microsoft has still not found a silver bullet to stop Macro abuse. Given that some core "features" of Macro scripting languages are the ability to execute arbitrary commands, and file read/write operations, it is doubtful that they ever will find a silver bullet. 