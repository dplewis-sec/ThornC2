"""HelpMixin — help command and command group definitions."""

from .ui import bold, cyan, grey, orange, err, pad


class HelpMixin:

    # Shown only when a rat is active
    _RAT_CMDS = ("Active Rat  (select one first with: use <rat_id>)", [
        (None, "Tasking workflow: queue a task → implant picks it up on next beacon → retrieve output"),
        ('command "<cmd>"',                "Queue a shell command  (shortcut for shell_exec module)"),
        ('command "<cmd>" -w [-t <s>]',   "Queue and wait for output (default timeout 60s)"),
        ("modules [search]",              "List modules with # index  (required before run)"),
        ("run <#|module_id> [k=v ...]",   "Queue any module by # or ID with optional parameters"),
        ("tasks",                          "List pending and completed tasks for this rat"),
        ("output <task_id>",               "Retrieve full output of a completed task"),
        (None, "Other"),
        ("shell [relay_host:port]",        "Interactive reverse shell via station TCP relay"),
        ("sleep <ms>",                     "Update beacon sleep interval"),
        ("shellcode <local_path>",         "Encrypt and deliver shellcode inline"),
        ("upload <local> <remote>",        "Push a file to the rat"),
        ("download <remote> <local>",      "Pull a file from the rat"),
        ("die",                            "Kill the implant"),
    ])

    # All command groups — used by do_help
    _HELP_GROUPS = [
        ("rats", "Rats", [
            ("rats",                           "List all rats"),
            ("use <# | rat_id>",               "Set active rat context"),
            ("back",                           "Clear active rat context"),
            ("info",                           "Show active rat details"),
            ("kill [# | rat_id | all]",        "Send die to implant and delete rat record"),
        ]),
        ("resources", "Resources", [
            ("modules [search]",               "List available modules  (sets # index)"),
            ("implants [search]",              "List generated implants"),
            ("stagers [search]",               "List generated stagers"),
            ("stations [search]",              "List generated stations"),
            ("shellcode",                      "List shellcode files"),
        ]),
        ("build", "Build & Generate", [
            (None, "Build  (local Rust required unless using 'build server')"),
            ("build",                          "Show build config + status"),
            ("build config",                   "Edit payload config (key/IV/URLs/filenames/imp_id)"),
            ("build all",                      "Full pipeline: stager + implant + ThornLDR shellcode"),
            ("build stager",                   "Compile + patch stager only"),
            ("build implant",                  "Compile + patch + ThornLDR shellcode only"),
            ("build server [all|stager|implant]", "Run build on C2 server, download artifacts when done"),
            ("build jscript",                  "Generate obfuscated JScript stager"),
            ("build lnk",                      "Generate LNK shortcut"),
            ("build zip",                      "Build everything, package into ZIP"),
            ("build deliver",                  "Push stager to active rat via PowerShell"),
            ("build encrypt <file> [out]",     "AES-encrypt a shellcode file for shellcode_load"),
            ("build thornldr",                 "Recompile ThornLDR stub (clears cache)"),
            (None, "Generate"),
            ("generate",                       "List available generators"),
            ("generate <language>",            "Assemble implant from component snippets"),
            ("generate station <language>",    "Assemble station from component snippets"),
        ]),
        ("logs", "Logs", [
            ("log [--imp <id>] [--rat <id>] [--limit <n>]", "Show activity log (newest first)"),
            ("report [--imp <id>] [filename]", "Export engagement report as markdown"),
        ]),
        ("users", "Users", [
            ("users",                          "List operators and their implant access"),
            ("useradd <username>",             "Create operator account and print API key"),
            ("userdel <username>",             "Delete an operator account"),
            ("grant <username> <imp_id>",      "Give a user access to an implant ID"),
            ("revoke <username> <imp_id>",     "Remove a user's access to an implant ID"),
        ]),
        ("system", "System", [
            ("config <url> <api_key>",         "Save/update the default connection profile"),
            ("config <name> <url> <api_key>",  "Save a named connection profile"),
            ("config list",                    "List all profiles  (* = active)"),
            ("config use <name>",              "Switch active profile"),
            ("config del <name>",              "Delete a profile"),
            ("reload",                         "Reload modules from disk"),
            ("theme [name]",                   "Switch colour theme"),
            ("help all",                       "Full command reference"),
            ("exit / quit",                    "Exit the console"),
        ]),
    ]

    def _print_group(self, title, cmds):
        print(f"  {bold(orange(title))}")
        for name, desc in cmds:
            if name is None:
                print(f"\n    {orange(desc)}")
            else:
                print(f"    {pad(cyan(name), 38)}  {grey(desc)}")
        print()

    def do_help(self, arg):
        """help [section|all]  —  Show help (section: rats resources build logs users system)"""
        arg = arg.strip().lower()

        # 'help all' → full reference
        if arg == "all":
            print()
            if self.active_rat:
                self._print_group(*self._RAT_CMDS)
            for _, title, cmds in self._HELP_GROUPS:
                self._print_group(title, cmds)
            return

        # 'help <section>' → just that section
        if arg:
            match = next(((t, c) for k, t, c in self._HELP_GROUPS if k.startswith(arg)), None)
            if match:
                print()
                self._print_group(*match)
            else:
                err(f"Unknown section '{arg}'  —  sections: " +
                    "  ".join(k for k, _, _ in self._HELP_GROUPS))
            return

        # bare 'help' → show active rat commands first if in rat context, then sections
        print()
        if self.active_rat:
            self._print_group(*self._RAT_CMDS)
        sections = "  ·  ".join(cyan(k) for k, _, _ in self._HELP_GROUPS)
        print(f"  {bold(orange('Sections:'))}  {sections}")
        print()
        print(f"    {pad(cyan('help <section>'), 38)}  {grey('show commands for a section')}")
        print(f"    {pad(cyan('help all'), 38)}  {grey('full command reference')}")
        print()
