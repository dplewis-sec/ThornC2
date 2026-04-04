# bab/assemble.py — Rust crate assembler
#
# Discovers component snippets from code_snippets/, copies .rs files into a
# temp build directory, generates Cargo.toml from merged component deps, and
# invokes cargo. Replaces the static builder/src/ crates.

import copy
import json
import re
import shutil
from pathlib import Path

from .config import HERE, BUILD_DIR
from .ui import section, ok, err, info, bold, BuildAborted

SNIPPETS_ROOT    = HERE.parent / "code_snippets"
IMPLANTS_SNIPPETS = SNIPPETS_ROOT / "implants_and_stations" / "Rust"
STAGERS_SNIPPETS  = SNIPPETS_ROOT / "stagers" / "Rust"

# Component types assembled in this order for the implant
IMPLANT_COMPONENTS = ["config", "crypto", "channel", "sleep", "evasion", "execution", "main"]

# Release profiles
IMPLANT_PROFILE = [
    ("opt-level",     '"z"'),
    ("strip",         "true"),
    ("panic",         '"abort"'),
    ("lto",           '"fat"'),
    ("codegen-units", "1"),
]

STAGER_PROFILE = [
    ("opt-level",     "3"),
    ("strip",         "true"),
    ("panic",         '"abort"'),
    ("lto",           '"thin"'),
    ("codegen-units", "1"),
]

# ── Manifest loading ──────────────────────────────────────────────────────────

def _extract_first_object(text: str) -> str | None:
    try:
        start = text.index('{')
    except ValueError:
        return None
    depth = 0
    for i, ch in enumerate(text[start:], start):
        if ch == '{':   depth += 1
        elif ch == '}':
            depth -= 1
            if depth == 0:
                return text[start:i + 1]
    return None

def _load_manifest(d: Path) -> dict | None:
    m = d / "manifest.js"
    if not m.exists():
        return None
    try:
        raw = _extract_first_object(m.read_text())
        return json.loads(raw) if raw else None
    except Exception:
        return None

# ── Component discovery ───────────────────────────────────────────────────────

def _get_implant_components(component_type: str) -> list:
    base = IMPLANTS_SNIPPETS / component_type
    if not base.exists():
        return []
    results = []
    for d in sorted(base.iterdir()):
        if d.is_dir():
            m = _load_manifest(d)
            if m:
                results.append({"title": m.get("title", d.name), "path": d, "manifest": m})
    # Always put "None" first so it is option [0] regardless of directory sort order
    results.sort(key=lambda c: (0 if c["title"].lower() == "none" else 1, c["title"]))
    return results

def _get_stager_options() -> list:
    """Return all stager variants under stagers/Rust/<type>/<name>/."""
    results = []
    if not STAGERS_SNIPPETS.exists():
        return results
    for type_dir in sorted(STAGERS_SNIPPETS.iterdir()):
        if not type_dir.is_dir():
            continue
        for d in sorted(type_dir.iterdir()):
            if d.is_dir():
                m = _load_manifest(d)
                if m:
                    results.append({"title": m.get("title", d.name), "path": d, "manifest": m})
    return results

# ── Interactive selection ─────────────────────────────────────────────────────

def _pick(label: str, options: list, cfg_key: str = "", cfg: dict = None) -> dict | None:
    if not options:
        return None
    # Auto-select from config (by directory name, case-insensitive)
    if cfg and cfg_key:
        preset = cfg.get(f"component_{cfg_key}", "").strip().lower()
        if preset:
            match = next((o for o in options if o["path"].name.lower() == preset), None)
            if match:
                info(f"{label:<16} {match['title']}  {bold('(config)')}")
                return match
    if len(options) == 1:
        info(f"{label:<16} {options[0]['title']}")
        return options[0]
    print(f"\n  {bold(label)}:")
    for i, o in enumerate(options):
        print(f"    [{i}]  {o['title']}")
    while True:
        try:
            raw = input("  Select [0]: ").strip() or "0"
        except (EOFError, KeyboardInterrupt):
            print()
            raise BuildAborted("Aborted.")
        if raw.isdigit() and int(raw) < len(options):
            return options[int(raw)]
        err("Invalid selection")

# ── Cargo.toml generation ─────────────────────────────────────────────────────

def _merge_deps(deps_list: list) -> dict:
    """Merge cargo_deps dicts from multiple components, combining windows features."""
    merged = {}
    for deps in deps_list:
        for name, spec in deps.items():
            if name not in merged:
                merged[name] = copy.deepcopy(spec) if isinstance(spec, dict) else spec
            elif isinstance(spec, dict) and isinstance(merged[name], dict):
                existing = set(merged[name].get("features", []))
                merged[name]["features"] = sorted(existing | set(spec.get("features", [])))
    return merged

def _gen_cargo_toml(crate_name: str, deps: dict, profile: list) -> str:
    lines = [
        "[package]",
        f'name = "{crate_name}"',
        'version = "0.1.0"',
        'edition = "2021"',
        "",
        "[[bin]]",
        f'name = "{crate_name}"',
        'path = "src/main.rs"',
        "",
        "[dependencies]",
    ]
    for dep_name, spec in deps.items():
        if isinstance(spec, str):
            lines.append(f'{dep_name} = "{spec}"')
        elif isinstance(spec, dict):
            feats = ", ".join(f'"{f}"' for f in spec.get("features", []))
            lines.append(f'{dep_name} = {{ version = "{spec["version"]}", features = [{feats}] }}')
    lines += ["", "[profile.release]"]
    for key, val in profile:
        lines.append(f"{key} = {val}")
    return "\n".join(lines) + "\n"

# ── Assembly ──────────────────────────────────────────────────────────────────

def _write_crate(label: str, rs_files: dict, cargo_toml: str) -> Path:
    """Write assembled source files into BUILD_DIR/<label>/ and return the dir."""
    crate_dir = BUILD_DIR / label
    src_dir   = crate_dir / "src"
    src_dir.mkdir(parents=True, exist_ok=True)

    for filename, src_path in rs_files.items():
        shutil.copy2(src_path, src_dir / filename)

    (crate_dir / "Cargo.toml").write_text(cargo_toml)
    return crate_dir

def select_implant_components() -> dict:
    """Prompt the operator for component choices and return them as config keys.
    Does not write any files — used by the CLI before submitting a server build."""
    selections = {}
    for ct in IMPLANT_COMPONENTS:
        options = _get_implant_components(ct)
        c = _pick(ct.capitalize(), options)   # no cfg → always prompts if >1 option
        if c:
            selections[f"component_{ct}"] = c["path"].name
    return selections


def select_stager_component() -> dict:
    """Prompt for stager variant and return as a config key."""
    options = _get_stager_options()
    c = _pick("Stager", options)
    return {f"component_stager": c["path"].name} if c else {}


def assemble_implant(cfg: dict = None) -> bool:
    section("Assemble Implant")
    chosen = {}
    for ct in IMPLANT_COMPONENTS:
        options = _get_implant_components(ct)
        c = _pick(ct.capitalize(), options, cfg_key=ct, cfg=cfg)
        if c:
            chosen[ct] = c
        elif ct == "main":
            err("No main/beacon_loop component found")
            return False

    if not chosen:
        err("No components found in code_snippets/implants_and_stations/Rust/")
        return False

    # Collect .rs files and deps
    rs_files = {}
    all_deps = []
    for ct in IMPLANT_COMPONENTS:
        if ct not in chosen:
            continue
        c = chosen[ct]
        rs = next((f for f in c["path"].iterdir()
                   if f.suffix == ".rs" and f.name not in ("manifest.js",)), None)
        if not rs:
            err(f"No .rs file in {c['path']}")
            return False
        rs_files[rs.name] = rs
        all_deps.append(c["manifest"].get("cargo_deps", {}))

    cargo_toml = _gen_cargo_toml("implant", _merge_deps(all_deps), IMPLANT_PROFILE)
    _write_crate("implant", rs_files, cargo_toml)
    ok("Implant crate assembled")
    return True

def assemble_stager(cfg: dict = None) -> bool:
    section("Assemble Stager")
    options = _get_stager_options()
    chosen  = _pick("Stager", options, cfg_key="stager", cfg=cfg)
    if not chosen:
        err("No stager components found in code_snippets/stagers/Rust/")
        return False

    rs_files = {f.name: f for f in chosen["path"].iterdir()
                if f.suffix == ".rs"}
    if not rs_files:
        err(f"No .rs files in {chosen['path']}")
        return False

    deps      = chosen["manifest"].get("cargo_deps", {})
    cargo_toml = _gen_cargo_toml("stager", deps, STAGER_PROFILE)
    _write_crate("stager", rs_files, cargo_toml)
    ok("Stager crate assembled")
    return True
