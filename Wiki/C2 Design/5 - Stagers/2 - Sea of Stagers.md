## Other Potential Stager Extentions

There are plenty of [dangerous file types](https://filesec.io/#) we can potentially abuse to initiate arbitrary code execution. 

According to FILESEC.IO, the following have been known to trigger code execution on Windows hosts:

  | | | | | | 
|------|------|------|------|------|
 | .APPINSTALLER | .APPLICATION | .APPREF-MS | .APPX | .APPXBUNDLE |
 | .ASD | .BAT | .BZ2 | .CHM | .CMD |
 | .COM | .CPL | .DESKTOPTHEMEPACKFILE | .DIAGCAB | .DOC |
 | .DOCM | .DOT | .DOTM |  .EXE | .GADGET |
 | .GZ | .HTA | .HWPX | .ICS | .IMG |
 | .IQY | .ISO | .JNLP | .JS | .JSE |
 | .LNK | .MAM | .MHT | .MHTML | .MSC | .MSI |
 | .ODT | .OXPS | .PDF | .PIF | .POT |
 | .POTM | .PPS | .PPSM | .PPT | .PPTM |
 | .PUB | .REG | .RTF | .SCR | .SETTINGCONTENT-MS |
 | .SLDM | .SLK | .SVG | .TAR | .THEME |
 | .THEMEPACK | .URL | .UUE | .VBE | .VBS |
 | .WBK | .WEBSITE | .WSF | .WSH | .XLL |
 | .XLM | .XLS | .XLSB | .XLSM |.XLT |
 | .XLTM | .XPS | .XZ | .Z | .ZIP |

You can also get a nice idea of which file types might be useful as an attacker by looking at the list of extentions that are automatically blocked by Outlook:

<https://support.microsoft.com/en-us/office/blocked-attachments-in-outlook-434752e1-02d3-4e90-9124-8b81e49a8519>

## Stager Research and Developement
To start exploring these options, you can pick a random file type, do a little Google Foo on how it has been using in malware, and see if you can "pop calc.exe" with that file type. Popping calc demonstrates that you have obtained code execution. In some cases, we can just swap calc.exe with some other handy executable, like mshta.exe, and point it directly at a script out on the web. In other cases, we may need some other minimal I/O capabillities to complete our staging activities.

Once you have popped calc, you can start to play with other instuctions to see if you can read/write to disk, registry keys, or network connections directly from our stager. Once you have mapped the I/O primitives that are available from a particular file type, you can start to combine those I/O primitives with your ability to execute code, to piece together some stager variants. 

It is a good idea to experiment with multiple combinations. For example, mshta.exe is capable of running scripts stored on the target system, as well as scripts hosted over SMB and HTTP. It is good to know about, and experiment with, these capabilities for when they are needed.