"""Safety self-check for an installed Deceptrix: `python3 -m decoy.selfcheck --no-attack-tools`.

Confirms the install ships NO attack/lab tooling and that the controller holds metadata only (never a
credential). Exit 0 if clean, 1 with reasons otherwise. This is a defensive check: it runs no attack tool
and touches no network."""
import re
import sys
import tempfile
from pathlib import Path

# Paths that would mean offensive automation or lab-only code slipped into an install.
FORBIDDEN_PATHS = [
    "src/lab", "tools/attack", "tools/lab", "tools/copyuse", "tools/heldout.py",
    "tools/llm_score.py", "tools/diagnose.py", "tools/k2", "tools/k3", "tools/k4", "tools/k6",
]
_IMPORT_LAB = re.compile(r"^\s*(?:from|import)\s+lab\b", re.MULTILINE)


def scan(root) -> list[str]:
    """Problems found in an install rooted at `root`. An empty list means the tree is clean."""
    root = Path(root)
    problems = []
    for rel in FORBIDDEN_PATHS:
        if (root / rel).exists():
            problems.append(f"attack/lab tooling present: {rel}")
    src = root / "src"
    if src.is_dir():
        for py in sorted(src.rglob("*.py")):
            if _IMPORT_LAB.search(py.read_text(encoding="utf-8", errors="replace")):
                problems.append(f"imports the lab package: {py.relative_to(root)}")
    return problems


def controller_is_metadata_only() -> bool:
    """The controller must refuse any enrolment record carrying a credential (metadata only, safety D1a)."""
    from identity.controller import Controller
    with tempfile.TemporaryDirectory() as d:
        c = Controller(Path(d) / "journal")
        try:
            c.enrol([{"id": "x", "service": "s", "user": "u", "laptop": "LT-1", "password": "secret"}])
            return False
        except ValueError:
            return True


def check(root) -> list[str]:
    problems = scan(root)
    if not controller_is_metadata_only():
        problems.append("controller accepted a credential (must be metadata only)")
    return problems


def _default_root() -> Path:
    # src/decoy/selfcheck.py -> the install root is two parents up from the package directory.
    return Path(__file__).resolve().parents[2]


def _main(argv=None):
    import argparse
    ap = argparse.ArgumentParser(
        prog="decoy.selfcheck",
        description="Confirm an install ships no attack tooling and keeps metadata only.")
    ap.add_argument("--no-attack-tools", action="store_true",
                    help="assert no attack/lab tooling is present and the controller is metadata-only")
    ap.add_argument("--root", default=None, help="install root to scan (default: this install)")
    args = ap.parse_args(argv)
    root = Path(args.root) if args.root else _default_root()
    problems = check(root)
    if problems:
        sys.stderr.write("selfcheck FAILED:\n" + "\n".join(f"  - {p}" for p in problems) + "\n")
        return 1
    sys.stdout.write("selfcheck OK: no attack tooling, controller is metadata-only\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(_main())
