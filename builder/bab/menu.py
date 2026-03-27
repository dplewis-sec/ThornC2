# bab/menu.py — menu rendering and main interaction loop

from .ui      import section, ok, err, info, bold, cyan, grey
from .config  import show_config, edit_config
from .build   import build_all, build_stager, build_implant
from .jscript import do_stager
from .lnk     import do_lnk
from .zip     import embed_in_zip

MENU_ITEMS = [
    ("1", "Show config",                  "display current key / IV / URL / imp_id"),
    ("2", "Edit config",                  "key / IV / URL / imp_id / stager URL"),
    ("3", "Compile Rust Stager + Implant","stager + implant → patch → donut"),
    ("4", "Generate JScript stager",      "obfuscated JS that downloads + runs a URL"),
    ("5", "Generate LNK",                 "spoofed shortcut via lnk-it-up"),
    ("6", "Package into ZIP",             "build everything then bundle into ZIP"),
    ("9", "Advanced",                     "individual build steps"),
    ("0", "Quit",                         ""),
]

ADVANCED_ITEMS = [
    ("1", "Build stager",  "compile + patch stager_release.exe"),
    ("2", "Build implant", "compile → patch → donut → beacon.bin"),
    ("0", "Back",          ""),
]

def _print_items(items):
    for key, label, note in items:
        note_str = f"  {grey(note)}" if note else ""
        print(f"    {cyan(f'[{key}]'): <10} {label}{note_str}")
    print()

def advanced_menu(cfg: dict):
    while True:
        section("Advanced")
        _print_items(ADVANCED_ITEMS)
        try:
            choice = input(f"  {bold('>')} ").strip()
        except (EOFError, KeyboardInterrupt):
            print()
            break
        print()
        if choice == "0":
            break
        elif choice == "1":
            build_stager(cfg)
        elif choice == "2":
            build_implant(cfg)
        else:
            err(f"Unknown option: '{choice}'")
        print()
        try:
            input(f"  {grey('Press Enter to continue …')}")
        except (EOFError, KeyboardInterrupt):
            break

def menu(cfg: dict):
    while True:
        section("Actions")
        _print_items(MENU_ITEMS)
        try:
            choice = input(f"  {bold('>')} ").strip()
        except (EOFError, KeyboardInterrupt):
            print()
            break

        print()

        if choice in ("0", "q", "exit"):
            break
        elif choice == "1":
            show_config(cfg)
        elif choice == "2":
            cfg = edit_config(cfg)
        elif choice == "3":
            build_all(cfg)
        elif choice == "4":
            do_stager(cfg)
        elif choice == "5":
            do_lnk(cfg)
        elif choice == "6":
            build_all(cfg)
            embed_in_zip(cfg)
        elif choice == "9":
            advanced_menu(cfg)
            continue
        else:
            err(f"Unknown option: '{choice}'")

        print()
        try:
            input(f"  {grey('Press Enter to continue …')}")
        except (EOFError, KeyboardInterrupt):
            break
