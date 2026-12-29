"""Loopback acceptance of the served decoy system (identity.deploy): the REAL HTTP path, graded from the
controller. watch = alarm only; enforce = alarm + laptop/user cut; a real login stays silent in both. Binds
127.0.0.1:0 only; benign isolate (no iptables)."""
from identity.deploy import loopback_acceptance, main


def test_enforce_mode_alarms_and_cuts_over_real_http():
    ok, checks = loopback_acceptance("enforce")
    d = dict(checks)
    assert ok, checks
    assert d["fake login over HTTP raises a login alarm in the controller"]
    assert d["the laptop is cut in the controller"]
    assert d["the user is cut in the controller"]
    assert d["the cut was enforced through the benign isolate (no iptables)"]
    assert d["real login over HTTP stays silent (no alarm)"]


def test_watch_mode_alarms_but_does_not_cut():
    ok, checks = loopback_acceptance("watch")
    d = dict(checks)
    assert ok, checks
    assert d["fake login over HTTP raises a login alarm in the controller"]
    assert d["no cutoff is journalled (watch is warn-only)"]
    assert d["nothing was enforced on the host (watch)"]
    assert d["real login over HTTP stays silent (no alarm)"]


def test_an_unknown_mode_is_rejected():
    import pytest
    with pytest.raises(ValueError):
        loopback_acceptance("destroy")


def test_cli_exits_zero_on_pass_for_both_modes():
    assert main(["--loopback-acceptance", "--mode", "watch"]) == 0
    assert main(["--loopback-acceptance", "--mode", "enforce"]) == 0


def test_cli_usage_is_rejected_without_the_flag_or_mode():
    assert main([]) == 2
    assert main(["--loopback-acceptance"]) == 2
    assert main(["--loopback-acceptance", "--mode", "bogus"]) == 2
