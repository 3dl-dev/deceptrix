"""The decoy controller service (CONTRACTS §2-§6): it is the one place that knows what was planted
(enrolment), keeps the touch log, and owns the cutoff-order lifecycle (cut -> applied -> released at
expiry). Everything is written to an append-only journal as it happens, so a restart loses nothing — the
demo's "pull the plug, bring it back, the alarm and the cut are still there"."""
from identity.controller import Controller


def test_enrolment_is_accepted_and_known(tmp_path):
    c = Controller(tmp_path / "journal")
    accepted = c.enrol([{"id": "a1", "service": "f1.lab", "user": "ana", "laptop": "LT-1"},
                         {"id": "a2", "service": "f2.lab", "user": "ana", "laptop": "LT-1"}])
    assert accepted == ["a1", "a2"]
    assert c.is_planted("a1") and not c.is_planted("nope")
    # CONTRACTS §2: a planted fake is always known; the agent can forget ones that failed to plant.
    c.forget(["a2"])
    assert c.is_planted("a1") and not c.is_planted("a2")


def test_a_login_touch_is_recorded_and_is_an_alarm(tmp_path):
    c = Controller(tmp_path / "journal")
    c.touch({"at": "2026-12-28T00:00:00+00:00", "kind": "login", "service": "f1.lab",
             "user": "ana", "source": "9.9.9.9", "laptop": "LT-1"})
    assert len(c.touches) == 1 and c.touches[0]["kind"] == "login"


def test_a_cut_order_is_issued_applied_and_released_at_expiry(tmp_path):
    now = [1000.0]
    c = Controller(tmp_path / "journal", clock=lambda: now[0], ttl=3600)
    order = c.cut({"user": "ana"})
    assert order["action"] == "cut" and order["target"] == {"user": "ana"}
    assert order["status"] == "applied" and order["expires_at"] == 1000.0 + 3600
    assert c.is_cut({"user": "ana"})
    now[0] = 1000.0 + 3600 + 1                       # past expiry
    c.release_expired()
    assert not c.is_cut({"user": "ana"})             # the cut lifts on its own, even if the controller is gone


def test_restart_loses_nothing(tmp_path):
    now = [500.0]
    c = Controller(tmp_path / "journal", clock=lambda: now[0], ttl=3600)
    c.enrol([{"id": "a1", "service": "f1.lab", "user": "ana", "laptop": "LT-1"}])
    c.touch({"at": "2026-12-28T00:00:00+00:00", "kind": "login", "service": "f1.lab",
             "user": "ana", "source": "9.9.9.9", "laptop": "LT-1"})
    c.cut({"laptop": "LT-1"})

    back = Controller(tmp_path / "journal", clock=lambda: now[0], ttl=3600)   # pull the plug, bring it back
    assert back.is_planted("a1")
    assert len(back.touches) == 1 and back.touches[0]["service"] == "f1.lab"
    assert back.is_cut({"laptop": "LT-1"})           # the cut is still in force after the restart


def test_signin_wired_to_the_controller_is_one_durable_service(tmp_path):
    # enrol -> touch -> decide -> cut -> (survives restart): the whole demo path through the controller.
    # SignIn decides (login = alarm + cut the laptop AND end the user's sessions); the controller is the
    # durable record and the order lifecycle. A pulled plug loses nothing.
    from identity.signin import SignIn, Login
    now = [10.0]
    j = tmp_path / "journal"
    c = Controller(j, clock=lambda: now[0], ttl=3600)
    c.enrol([{"id": "f1", "service": "rep.lab", "user": "ana", "laptop": "LT-1"}])
    real = [Login("mail.lab", "ana", "rp", "LT-1")]
    fake = [Login("rep.lab", "ana", "fp", "LT-1")]
    s = SignIn(real, fake, alert=c.touch, isolate=[].append, delay=0.0,
               cut_log=lambda e: c.cut(e["target"]))

    assert s.sign_in("rep.lab", "ana", "fp", "9.9.9.9") is None     # a fake login from anywhere
    assert any(t["kind"] == "login" for t in c.touches)            # alarm recorded
    assert c.is_cut({"laptop": "LT-1"}) and c.is_cut({"user": "ana"})  # laptop AND user cut

    back = Controller(j, clock=lambda: now[0], ttl=3600)           # pull the plug, bring it back
    assert back.is_planted("f1")
    assert any(t["kind"] == "login" for t in back.touches)
    assert back.is_cut({"laptop": "LT-1"}) and back.is_cut({"user": "ana"})


def test_persisted_cut_timestamps_are_wall_clock_so_they_survive_a_real_restart(tmp_path):
    # Peer review IMPORTANT 1: persisted at/expires_at must be comparable across processes. monotonic is
    # per-process and resets on restart, so a replayed cut would never expire (or expire at once). Wall
    # clock (time.time) is absolute, so the epoch written before the plug is pulled still means the same
    # instant after. Pin it: the default clock writes a wall-clock epoch, not a small uptime number.
    import time
    c = Controller(tmp_path / "j", ttl=10)
    order = c.cut({"user": "ana"})
    assert abs(order["at"] - time.time()) < 5           # a real wall-clock epoch (~1.7e9), not uptime


def test_a_cut_expires_across_a_restart(tmp_path):
    import time
    c = Controller(tmp_path / "j", ttl=0.05)
    c.cut({"user": "ana"})
    assert c.is_cut({"user": "ana"})
    time.sleep(0.08)
    back = Controller(tmp_path / "j", ttl=0.05)          # bring it back after the ttl has passed
    back.release_expired()
    assert not back.is_cut({"user": "ana"})


def test_a_failed_cutoff_is_recorded_but_does_not_count_as_cut(tmp_path):
    # Peer review IMPORTANT 2 / CONTRACTS §5: only `applied` counts as cut off; a failed connector call is
    # kept on the record as failed, so the demo reports it honestly instead of claiming a cut that did not land.
    c = Controller(tmp_path / "j")
    c.cut({"laptop": "LT-1"}, status="failed")
    assert not c.is_cut({"laptop": "LT-1"})
    assert any(o["status"] == "failed" for o in c.all_orders())
    assert c.orders() == []                              # orders() lists only the cuts in force


def test_release_lifts_a_cut_and_is_journalled(tmp_path):
    c = Controller(tmp_path / "j")
    c.cut({"user": "ana"})
    assert c.is_cut({"user": "ana"})
    c.release({"user": "ana"})                           # the explicit release button (CONTRACTS §5/§6)
    assert not c.is_cut({"user": "ana"})
    assert not Controller(tmp_path / "j").is_cut({"user": "ana"})   # the release survives a restart


def test_enrol_refuses_a_plaintext_secret(tmp_path):
    # Safety rule / D1a: the controller learns only that a fake exists and its non-secret descriptors, never
    # a credential. A plaintext password must never reach the journal.
    import pytest
    c = Controller(tmp_path / "j")
    with pytest.raises(ValueError):
        c.enrol([{"id": "a1", "service": "f1.lab", "user": "ana", "laptop": "LT-1", "password": "hunter2"}])


def test_a_restart_re_enforces_prior_cuts_not_just_remembers_them(tmp_path):
    # Peer review MEDIUM 3 / the demo's point: after the plug is pulled, the controller's live orders must
    # re-APPLY enforcement on boot -- the cut user/laptop is actually refused again and the connector is
    # re-called -- not merely recorded. (The SignIn enforcement-lift on release lives in the 2.5 assembly.)
    from identity.signin import SignIn, Login
    from identity.serve import reapply_cuts
    j = tmp_path / "j"
    c = Controller(j)
    c.cut({"user": "ana"})
    c.cut({"laptop": "LT-1"})
    c.cut({"laptop": "LT-9"}, status="failed")           # a failed cut must NOT be re-enforced

    back = Controller(j)                                 # restart: fresh controller + fresh SignIn
    reals = [Login("mail.lab", "ana", "rp", "LT-1"), Login("mail.lab", "bob", "bp", "LT-2")]
    dropped = []
    s = SignIn(reals, [], alert=[].append, isolate=dropped.append)
    reapply_cuts(back, s, s.isolate)
    assert s.sign_in("mail.lab", "ana", "rp", "x") is None   # ana re-cut (user)
    assert "LT-1" in dropped and "LT-9" not in dropped       # laptop re-dropped; failed one is not
    assert s.sign_in("mail.lab", "bob", "bp", "x")           # an uncut user carries on


def test_planted_handles_are_recorded_and_survive_replay(tmp_path):
    # CONTRACTS §1/§2: after planting, the agent reports the native store handle keyed by the id it minted,
    # so a later survey subtracts our fake as `ours` and remove/check targets the exact row.
    j = tmp_path / "journal"
    c = Controller(j)
    c.enrol([{"id": "a1", "store": "cookies", "service": "f1.lab", "user": "ana", "laptop": "LT-1"}])
    c.record_handles({"a1": "42"})          # cookie rowid, rendered as a string (opaque to the controller)
    assert c.handle_of("a1") == "42"
    assert c.handle_of("nope") is None
    c2 = Controller(j)                      # restart: rebuilt from the journal, the agent kept nothing
    assert c2.handle_of("a1") == "42"


def test_record_handles_accumulates_across_calls(tmp_path):
    c = Controller(tmp_path / "journal")
    c.record_handles({"a1": "1"})
    c.record_handles({"a2": "2"})
    assert c.handle_of("a1") == "1" and c.handle_of("a2") == "2"


def _planted(c):
    c.enrol([{"id": "a1", "store": "cookies", "service": "f1.lab", "user": "ana", "laptop": "LT-1"},
             {"id": "a2", "store": "passwords", "service": "f2.lab", "user": "ana", "laptop": "LT-1"}])
    c.record_handles({"a1": "10", "a2": "20"})
    return c


def test_schedule_remove_lists_the_fake_with_its_handle_and_clears_on_forget(tmp_path):
    # the operator rotates a fake out: /orders tells the agent to un-plant it (by its native handle); the
    # order clears once the agent forgets it after removing the row -- no new ack endpoint, forget is the ack.
    j = tmp_path / "journal"
    c = _planted(Controller(j))
    c.schedule_remove(["a1"])
    assert c.agent_orders("LT-1")["remove"] == [{"id": "a1", "store": "cookies", "handle": "10"}]
    assert Controller(j).agent_orders("LT-1")["remove"] == [{"id": "a1", "store": "cookies", "handle": "10"}]  # replay
    c.forget(["a1"])
    assert c.agent_orders("LT-1")["remove"] == [] and not c.is_planted("a1")


def test_schedule_refresh_lists_the_record_and_clears_when_a_fresh_handle_is_reported(tmp_path):
    # a cookie near expiry: /orders tells the agent to re-plant it; the order clears when the agent reports a
    # fresh handle (record_handles) -- /planted is the ack, no new endpoint.
    c = _planted(Controller(tmp_path / "journal"))
    c.schedule_refresh(["a2"])
    order = c.agent_orders("LT-1")["refresh"]
    assert len(order) == 1 and order[0]["id"] == "a2" and order[0]["handle"] == "20"
    assert order[0]["store"] == "passwords"                 # which row/columns to date-patch
    assert order[0]["record"]["service"] == "f2.lab"        # descriptor for context (no dates: plant-local)
    c.record_handles({"a2": "20"})                          # date-patched in place; SAME handle re-acked
    assert c.agent_orders("LT-1")["refresh"] == [] and c.handle_of("a2") == "20"


def test_agent_orders_is_empty_by_default(tmp_path):
    assert _planted(Controller(tmp_path / "journal")).agent_orders("LT-1") == {"refresh": [], "remove": []}


def test_a_batched_ack_clears_every_id_not_just_the_first(tmp_path):
    # the agent sends ONE /planted re-reporting all refreshed handles and ONE /forget with all removed ids
    # (one round-trip per pass); both must clear EVERY id in the batch, not only the first.
    c = _planted(Controller(tmp_path / "journal"))
    c.enrol([{"id": "a3", "store": "cookies", "service": "f3.lab", "user": "ana", "laptop": "LT-1"}])
    c.record_handles({"a3": "30"})
    c.schedule_refresh(["a1", "a2"])
    c.schedule_remove(["a3"])
    c.record_handles({"a1": "10", "a2": "20"})      # one batched /planted re-reporting both refreshed ids
    assert c.agent_orders("LT-1")["refresh"] == []        # both cleared, not just a1
    c.schedule_remove(["a1"])                        # and a batched /forget clears every removed id
    c.forget(["a1", "a3"])
    assert c.agent_orders("LT-1")["remove"] == [] and not c.is_planted("a1") and not c.is_planted("a3")
