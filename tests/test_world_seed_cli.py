"""`python3 -m world.seed --new` mints a fresh per-install secret seed. Safety comes from this seed,
not from the code being secret, so each install draws its fakes from fresh randomness."""
import os
import subprocess
import sys

from world.seed import new_seed


def test_new_seed_is_32_fresh_bytes():
    a, b = new_seed(), new_seed()
    assert isinstance(a, bytes) and len(a) == 32
    assert a != b                                    # fresh each time


def test_cli_prints_a_fresh_hex_seed():
    r = subprocess.run([sys.executable, "-m", "world.seed", "--new"],
                       capture_output=True, text=True, env={**os.environ, "PYTHONPATH": "src"})
    assert r.returncode == 0, r.stderr
    out = r.stdout.strip()
    assert len(out) == 64 and all(ch in "0123456789abcdef" for ch in out)
    # two invocations differ
    r2 = subprocess.run([sys.executable, "-m", "world.seed", "--new"],
                        capture_output=True, text=True, env={**os.environ, "PYTHONPATH": "src"})
    assert r2.stdout.strip() != out
