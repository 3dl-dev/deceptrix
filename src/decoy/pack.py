"""The workstation decoy pack: plant traces of fake use into a home directory.

Adds to what is there and never rewrites it. The returned manifest says what was added,
so it can be taken out again; keep it away from the protected machine.
"""
from pathlib import Path

# History is read newest-last, so old-looking entries go first; settings the user
# wrote themselves must keep precedence, so ssh additions go last.
BEFORE = {".bash_history"}
TARGETS = {".bash_history": ".bash_history", ".ssh/config": ".ssh/config"}


def plant(files: dict[str, str], home: Path, manifest: dict | None = None) -> dict:
    added = dict(manifest or {})
    for name, target in TARGETS.items():
        path = Path(home) / target
        text = added.get(target, files[name])
        old = path.read_text() if path.exists() else ""
        added[target] = text
        if text in old:
            continue
        if not path.exists():
            path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            path.touch(mode=0o600)
        if target in BEFORE:
            path.write_text(text + old)
        else:
            path.write_text(old + ("\n" if old else "") + text)
    return added
