"""`python3 -m decoy.selfcheck --no-attack-tools` confirms an install ships no attack/lab tooling and
that the controller holds metadata only (never a credential). It is a defensive check: no attack tool,
no network."""
import os
import subprocess
import sys

from decoy import selfcheck


def test_a_clean_tree_has_no_problems(tmp_path):
    (tmp_path / "src" / "decoy").mkdir(parents=True)
    (tmp_path / "src" / "decoy" / "ok.py").write_text("import json\n")
    assert selfcheck.scan(tmp_path) == []


def test_attack_tooling_in_the_tree_is_flagged(tmp_path):
    (tmp_path / "tools" / "attack").mkdir(parents=True)
    assert any("attack" in p for p in selfcheck.scan(tmp_path))


def test_a_lab_import_is_flagged(tmp_path):
    (tmp_path / "src" / "decoy").mkdir(parents=True)
    (tmp_path / "src" / "decoy" / "bad.py").write_text("from lab import vm\n")
    assert any("lab" in p for p in selfcheck.scan(tmp_path))


def test_the_controller_refuses_a_credential_so_it_is_metadata_only():
    assert selfcheck.controller_is_metadata_only() is True


def test_cli_passes_on_a_clean_root_and_fails_on_a_dirty_one(tmp_path):
    clean = tmp_path / "clean"
    (clean / "src" / "decoy").mkdir(parents=True)
    r = subprocess.run([sys.executable, "-m", "decoy.selfcheck", "--no-attack-tools", "--root", str(clean)],
                       capture_output=True, text=True, env={**os.environ, "PYTHONPATH": "src"})
    assert r.returncode == 0, r.stdout + r.stderr
    assert "OK" in r.stdout

    dirty = tmp_path / "dirty"
    (dirty / "src" / "lab").mkdir(parents=True)
    r2 = subprocess.run([sys.executable, "-m", "decoy.selfcheck", "--no-attack-tools", "--root", str(dirty)],
                        capture_output=True, text=True, env={**os.environ, "PYTHONPATH": "src"})
    assert r2.returncode == 1
    assert "FAILED" in r2.stderr
