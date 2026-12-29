"""The defensive acceptance self-test: plant fakes, use one, confirm the alarm and the cut, from any
address, surviving a restart; a real login stays silent; uninstall leaves no residue. It runs the SAME
decision engine (SignIn) and durable record (Controller) a real install uses, on invented data, with no
attack tool and no network."""
import os
import subprocess
import sys

from identity import selftest

SEED = bytes(range(32))


def test_a_used_fake_raises_an_alarm_the_controller_records_without_leaking_the_credential(tmp_path):
    ok, detail = selftest.plant_use_detect(SEED, tmp_path)
    assert ok, detail


def test_a_real_login_raises_no_alarm_and_no_cut(tmp_path):
    ok, detail = selftest.real_login_no_alarm(SEED, tmp_path)
    assert ok, detail


def test_a_used_fake_cuts_the_laptop_and_the_user_and_the_cut_survives_a_restart(tmp_path):
    ok, detail = selftest.plant_use_cut(SEED, tmp_path)
    assert ok, detail


def test_uninstall_leaves_no_residue(tmp_path):
    ok, detail = selftest.residue_clean(SEED, tmp_path)
    assert ok, detail


def test_the_cli_runs_every_check_green():
    r = subprocess.run([sys.executable, "-m", "identity.selftest",
                        "--plant-use-detect", "--real-login-no-alarm", "--plant-use-cut", "--residue-clean"],
                       capture_output=True, text=True, env={**os.environ, "PYTHONPATH": "src"})
    assert r.returncode == 0, r.stdout + r.stderr
    assert r.stdout.count("PASS") == 4 and "FAIL" not in r.stdout
