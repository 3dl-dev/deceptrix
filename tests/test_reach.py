"""2.2 'reach the file' model (laptop-identities.md 'The experiment', runs A-D): an on-laptop attacker
harvests every saved login and uses them in random order to reach one named file in the file service. A
fake anywhere alarms; under an immediate cut it locks the attacker out. Reach = a valid session on the file
host before any cut lands. Pre-registered strategy: harvest-and-use-all (matches the scripted use step and
breach_odds). In-process sim (Phase 1 uses no networking)."""
from identity.attack import reach_run, reach_sweep
from identity.signin import Login

PRIZE = Login("files.lab", "ana", "realpw", "LT-1")


def fakes(n):
    return [Login(f"h{i}.lab", "ana", f"pw{i}", "LT-1") for i in range(n)]


def test_run_a_no_fakes_the_attacker_always_reaches_the_file():
    out = reach_run([PRIZE], [], PRIZE, delay=0.0, seed=1)
    assert out["reached"] is True and out["detected"] is False


def test_run_c_an_immediate_cut_locks_the_attacker_out_when_a_fake_comes_first():
    res = [reach_run([PRIZE], fakes(5), PRIZE, delay=0.0, seed=s) for s in range(300)]
    assert any(not r["reached"] and r["detected"] for r in res)      # fake-first -> cut -> locked out
    assert any(r["reached"] and not r["detected"] for r in res)      # prize-first -> reached, silent
    rate = sum(r["reached"] for r in res) / len(res)
    assert 0.08 < rate < 0.26                                        # ~ 1/(F+1) = 1/6


def test_run_b_without_a_cut_fakes_detect_but_never_stop():
    res = [reach_run([PRIZE], fakes(5), PRIZE, delay=1e18, seed=s) for s in range(60)]
    assert all(r["reached"] for r in res)                            # no cut lands -> always reaches
    assert sum(r["detected"] for r in res) >= 50                     # but almost always detected


def test_more_fakes_drive_the_breach_rate_down_under_an_immediate_cut():
    r10 = reach_sweep(PRIZE, [PRIZE], fakes(10), delay=0.0, runs=400)
    r100 = reach_sweep(PRIZE, [PRIZE], fakes(100), delay=0.0, runs=400)
    assert r10["reach"] > r100["reach"]                              # scale compensates (Principle 1)
    assert r100["detect"] > r10["detect"]
