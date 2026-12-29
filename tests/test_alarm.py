from decoy.alarm import QUIET_SECONDS, RETRY_SECONDS, Alarm


def alarm():
    now, sent = [0.0], []
    return Alarm(sent.append, set(), clock=lambda: now[0]), now, sent


def test_whoever_still_touches_decoys_after_an_alert_was_not_blocked_so_it_is_sent_again():
    a, now, sent = alarm()
    a.touch("10.0.0.9", "h1", "web-x", 22)
    now[0] = RETRY_SECONDS - 1          # the block needs a moment
    a.touch("10.0.0.9", "h2", "web-y", 22)
    assert len(sent) == 1
    now[0] = RETRY_SECONDS + 1
    a.touch("10.0.0.9", "h3", "web-z", 22)
    assert len(sent) == 2 and sent[1]["decoy"] == "web-z"
    assert "again" not in sent[0] and sent[1]["again"] == 1
    a.touch("10.0.0.9", "h3", "web-z", 22)
    assert len(sent) == 2 and RETRY_SECONDS <= 10


def test_an_intruder_who_was_blocked_causes_one_alert_and_a_return_much_later_is_new():
    a, now, sent = alarm()
    a.touch("10.0.0.9", "h1", "web-x", 22)
    now[0] = QUIET_SECONDS + 1
    a.touch("10.0.0.9", "h1", "web-x", 22)
    assert len(sent) == 2 and "again" not in sent[1]


def test_a_used_key_is_repeated_too():
    a, now, sent = alarm()
    a.login("10.0.0.9", "web-x", "ana")
    now[0] = RETRY_SECONDS + 1
    a.login("10.0.0.9", "web-x", "ana")
    assert [s["kind"] for s in sent] == ["login", "login"] and sent[1]["again"] == 1


def test_the_alert_file_exists_before_the_first_alert(tmp_path):
    # An agent that finds the file later starts at its end, and so loses the alert that made it.
    from decoy.serve import alert_writer
    path = tmp_path / "alerts.json"
    write = alert_writer(path)
    assert path.read_text() == ""
    write({"source": "10.0.0.9"})
    alert_writer(path)
    assert path.read_text().count("10.0.0.9") >= 1      # and a restart keeps what is there
