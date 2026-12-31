"""The 2.5 two-laptop demo engine (BUILD-PLAN 2.5): normal laptop works silently, attacker laptop is
detected and cut, and a cut survives the pull-the-plug restart as enforcement."""
from identity.demo import (normal_laptop, attacker_tally, attacker_no_fakes,
                             session_ride_undefended, session_ride_defended, pull_the_plug, run)


def test_the_normal_laptop_works_and_never_alarms():
    out = normal_laptop()
    assert out["reached"] is True            # she reaches her file
    assert out["logins_touched"] == 0        # no fake ever touched
    assert out["cuts"] == 0                   # nothing cut -- the product stays silent (Principle 6)


def test_the_attacker_laptop_is_detected_and_mostly_locked_out():
    out = attacker_tally(fakes_n=100, runs=200)
    assert out["detect_rate"] > 0.9          # a fake almost always alarms
    assert out["reach_rate"] < 0.1           # the cut locks the attacker out ~ 1/(F+1)


def test_fewer_fakes_let_more_attackers_through():
    assert attacker_tally(10, 400)["reach_rate"] > attacker_tally(100, 400)["reach_rate"]


def test_a_cut_survives_the_pull_the_plug_restart_as_enforcement(tmp_path):
    out = pull_the_plug(tmp_path / "journal")
    assert out["cut_before_restart"] is True
    assert out["cut_after_restart"] is True  # re-enforced on boot, not merely remembered
    assert {"user": "ana"} in out["orders_in_journal"]


def test_the_no_fakes_baseline_attacker_always_wins_and_is_never_cut():
    # BUILD-PLAN 7 / SIX-PAGER: the "without our fakes" arm -- the same attack reaches the file every time
    # and nothing alarms. This is the contrast that makes the "with fakes" arm land.
    out = attacker_no_fakes(runs=50)
    assert out["fakes"] == 0
    assert out["reach_rate"] == 1.0 and out["detect_rate"] == 0.0


def test_run_assembles_all_three_arms_with_attacker_named_and_caveats(tmp_path):
    out = run(tmp_path / "journal", fakes_n=100, runs=20)
    assert out["baseline_no_fakes"]["reach_rate"] == 1.0            # arm 1: no fakes -> wins
    assert out["attacker"]["runs"] == 20 and out["attacker"]["reach_rate"] < 0.2   # arm 2: with fakes
    assert out["normal"]["reached"] and out["normal"]["cuts"] == 0  # arm 3: employee silent
    assert out["restart"]["cut_after_restart"] is True
    assert "harvester" in out["attacker_model"]                    # the attacker is named in-frame
    assert any("revoke" in c for c in out["caveats"])              # honest caveats carried in the result


def test_session_ride_is_undefended_without_fake_cookies_but_caught_with_them():
    # The K2 FAIL and its v1 remedy: riding the real live session reaches the file silently; add fake session
    # cookies and riding one alarms (fake-session) + cuts, so the vector is caught ~ 1/(F+1).
    und = session_ride_undefended(runs=30)
    assert und["reach_rate"] == 1.0 and und["detect_rate"] == 0.0
    defd = session_ride_defended(fake_cookies_n=100, runs=300)
    assert defd["detect_rate"] > 0.9 and defd["reach_rate"] < 0.1
