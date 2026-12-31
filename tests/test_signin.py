from identity.signin import Login, SignIn, breach_odds, fake_session_token, password_hash

REAL = Login("mail.lab", "ana", "right horse", "laptop-1")
MAIL = Login("wiki.lab", "ana", "another one", "laptop-1")
OTHER = Login("mail.lab", "ben", "battery", "laptop-2")
FAKE = Login("reports.lab", "ana", "never used", "laptop-1")


def service(delay=0.0):
    now, alerts, cut = [100.0], [], []
    s = SignIn(real=[REAL, MAIL, OTHER], fake=[FAKE], alert=alerts.append, isolate=cut.append,
               delay=delay, clock=lambda: now[0])
    return s, now, alerts, cut


def test_a_hash_only_fake_login_detects_its_own_password_and_cuts():
    # The product enrols a password fake HASH-only (the controller never holds a usable password). The decoy
    # site must still recognise the fake's own password when the attacker harvests it and logs in -- it
    # verifies the submitted password against the enrolled scrypt hash, not a stored plaintext.
    now, alerts, cut = [100.0], [], []
    hashed = Login("reports.lab", "ana", "", "laptop-1", password_hash=password_hash("minted-fp"))
    s = SignIn(real=[REAL], fake=[hashed], alert=alerts.append, isolate=cut.append, clock=lambda: now[0])
    # the fake's own (harvested) password -> login touch + cut, exactly like a plaintext fake
    assert s.sign_in("reports.lab", "ana", "minted-fp", "10.0.0.5") is None
    assert len(alerts) == 1 and alerts[0]["kind"] == "login" and alerts[0]["user"] == "ana"
    assert cut == ["laptop-1"]
    assert "minted-fp" not in str(alerts)                    # the password is never echoed in the touch


def test_a_hash_only_fake_login_treats_a_wrong_password_as_a_visit():
    now, alerts, cut = [100.0], [], []
    hashed = Login("reports.lab", "ana", "", "laptop-1", password_hash=password_hash("minted-fp"))
    s = SignIn(real=[REAL], fake=[hashed], alert=alerts.append, isolate=cut.append, clock=lambda: now[0])
    assert s.sign_in("reports.lab", "ana", "wrong", "10.0.0.5") is None
    assert len(alerts) == 1 and alerts[0]["kind"] == "visit" and alerts[0]["user"] is None
    assert not cut                                           # one wrong password does not cut


def test_a_real_login_works_and_raises_nothing():
    s, _, alerts, cut = service()
    token = s.sign_in("mail.lab", "ana", "right horse", "10.0.0.5")
    assert token and s.valid("mail.lab", token) == "ana" and not alerts and not cut


def test_a_mistyped_password_warns_on_a_fake_name_but_does_not_cut():
    # A real user's typo on a real name is nothing. A single wrong password on a FAKE name is a visit
    # (Warn) -- a fake name is a signal -- but people fat-finger, so one attempt does not cut.
    s, _, alerts, cut = service()
    assert s.sign_in("mail.lab", "ana", "rihgt horse", "10.0.0.5") is None       # real name, wrong pw: nothing
    assert alerts == []
    assert s.sign_in("reports.lab", "ana", "guess", "10.0.0.5") is None          # fake name, wrong pw: a visit
    assert len(alerts) == 1 and alerts[0]["kind"] == "visit" and alerts[0]["user"] is None
    assert "guess" not in str(alerts) and not cut                                # no password leak, no cut
    assert s.sign_in("mail.lab", "ana", "right horse", "10.0.0.5")               # the real user still gets in


def test_repeated_guesses_on_a_fake_name_cut_whoever_guessed_and_not_its_owner():
    s, _, alerts, cut = service()                                                # delay 0, escalate 3
    for i in range(3):
        assert s.sign_in("reports.lab", "ana", f"guess{i}", "203.0.113.7") is None
    assert [a["kind"] for a in alerts] == ["visit", "visit", "visit"]
    assert s.blocked == {"203.0.113.7"} and cut == []                            # the third crossed the threshold
    assert s.sign_in("mail.lab", "ana", "right horse", "203.0.113.7") is None    # the guesser is cut off
    assert s.sign_in("mail.lab", "ana", "right horse", "10.0.0.5")               # the employee is not


def test_a_fake_login_cuts_off_the_laptop_it_was_planted_on_wherever_it_is_used():
    s, _, alerts, cut = service()
    before = s.sign_in("mail.lab", "ana", "right horse", "10.0.0.5")
    assert s.sign_in("reports.lab", "ana", "never used", "203.0.113.7") is None
    assert [(a["laptop"], a["source"], a["service"], a["user"]) for a in alerts] == [("laptop-1", "203.0.113.7", "reports.lab", "ana")]
    assert "never used" not in str(alerts)
    assert cut == ["laptop-1"] and s.valid("mail.lab", before) is None
    # Every login kept on that laptop is burnt, from any address; other people carry on working.
    assert s.sign_in("wiki.lab", "ana", "another one", "198.51.100.1") is None
    assert s.sign_in("mail.lab", "ben", "battery", "10.0.0.6")


def test_a_slow_cut_leaves_a_window():
    s, now, alerts, cut = service(delay=300)
    s.sign_in("reports.lab", "ana", "never used", "10.0.0.5")
    assert alerts and not cut                       # known at once, acted on late
    now[0] += 299
    token = s.sign_in("mail.lab", "ana", "right horse", "10.0.0.5")
    assert token and s.valid("mail.lab", token)
    s.sign_in("reports.lab", "ana", "never used", "10.0.0.5")      # trying again does not postpone it
    now[0] += 1
    assert s.valid("mail.lab", token) is None and s.sign_in("mail.lab", "ana", "right horse", "10.0.0.5") is None
    assert cut == ["laptop-1"]


def test_the_cut_does_not_wait_for_another_attempt():
    s, now, _, cut = service(delay=2)
    s.sign_in("reports.lab", "ana", "never used", "10.0.0.5")
    s.settle()
    assert not cut
    now[0] += 2
    s.settle()              # what the running service calls on a timer
    assert cut == ["laptop-1"]


def test_a_refused_fake_looks_like_a_refused_real_login():
    s, _, _, _ = service()
    assert s.sign_in("reports.lab", "ana", "never used", "x") is s.sign_in("mail.lab", "nobody", "x", "x") is None


def test_the_odds_a_blind_attacker_uses_a_real_login_before_the_cut():
    assert breach_odds(fakes=10, real=1, tries=1) == 1 / 11
    assert round(breach_odds(100, 1, 1), 4) == 0.0099
    assert round(breach_odds(100, 5, 1), 4) == 0.0476        # more real logins, worse odds
    assert round(breach_odds(1000, 1, 300), 2) == 0.30       # a five-minute delay at one try a second
    assert breach_odds(10, 1, 50) == 1


def test_a_session_opens_only_the_site_it_was_made_for():
    s, _, _, _ = service()
    assert s.valid("wiki.lab", s.sign_in("mail.lab", "ana", "right horse", "x")) is None


def test_a_cut_ends_the_users_sessions_everywhere_and_logs_both_targets():
    # CONTRACTS §4: a login touch cuts the laptop AND ends the user's sessions, so a thief using the
    # user's real creds from ELSEWHERE (the copy-and-use-elsewhere case) is stopped, not just the laptop.
    cutlog = []
    s = SignIn([REAL, OTHER], [FAKE], alert=[].append, isolate=[].append, cut_log=cutlog.append)
    tok = s.sign_in("mail.lab", "ana", "right horse", "10.0.0.5")
    assert s.valid("mail.lab", tok) == "ana"
    assert s.sign_in("reports.lab", "ana", "never used", "203.0.113.7") is None    # fake login from elsewhere
    assert s.valid("mail.lab", tok) is None                                        # ana's session is ended
    assert s.sign_in("mail.lab", "ana", "right horse", "10.0.0.9") is None          # ana refused anywhere now
    assert s.sign_in("mail.lab", "ben", "battery", "10.0.0.6")                      # a different user is fine
    targets = [c["target"] for c in cutlog]
    assert {"laptop": "laptop-1"} in targets and {"user": "ana"} in targets
    assert all(c["action"] == "cut" and "at" in c for c in cutlog)


def test_riding_a_planted_fake_session_cookie_alarms_and_cuts_both_laptop_and_user():
    # Fake session cookies in v1: a presented fake cookie value (fake_session_token) is a touch -> alarm +
    # cut the laptop AND end the named user's sessions (so the copy-elsewhere cut applies too).
    from identity.signin import fake_session_token
    alerts, cuts = [], []
    fake = Login("reports.lab", "ana", "neverused", "laptop-1")
    s = SignIn([Login("mail.lab", "ana", "right horse", "laptop-1")], [fake],
               alerts.append, cuts.append, delay=0.0, secret=b"seed")
    tok = fake_session_token(b"seed", "reports.lab", "ana")
    assert s.valid("reports.lab", tok) is None                       # riding it gets nobody in
    assert any(a["kind"] == "fake-session" and a["user"] == "ana" and a["service"] == "reports.lab"
               for a in alerts)                                      # alarm, names the user
    assert cuts == ["laptop-1"]                                     # laptop cut
    assert "ana" in s.cut_users                                     # user cut too (copy-elsewhere)


def test_a_fake_cookie_matches_only_its_own_service():
    from identity.signin import fake_session_token
    alerts = []
    fake = Login("reports.lab", "ana", "neverused", "laptop-1")
    s = SignIn([], [fake], alerts.append, [].append, secret=b"seed")
    tok = fake_session_token(b"seed", "reports.lab", "ana")
    assert s.valid("mail.lab", tok) is None                          # same value, wrong service: no match
    assert not any(a["kind"] == "fake-session" for a in alerts)


def test_without_the_secret_there_is_no_cookie_detection():
    from identity.signin import fake_session_token
    alerts = []
    fake = Login("reports.lab", "ana", "neverused", "laptop-1")
    s = SignIn([], [fake], alerts.append, [].append)                 # no secret -> off (backward compatible)
    assert s.fake_cookies == {}
    assert s.valid("reports.lab", fake_session_token(b"seed", "reports.lab", "ana")) is None
    assert not any(a["kind"] == "fake-session" for a in alerts)


def test_an_empty_password_is_never_a_fakes_own():
    # A cookie fake is enrolled with no password at all, so nothing typed into the form can be its password.
    alerts, cut = [], []
    cookie_only = Login("reports.lab", "ana", "", "laptop-1")
    s = SignIn([REAL], [cookie_only], alerts.append, cut.append, secret=b"seed")
    assert s.sign_in("reports.lab", "ana", "", "203.0.113.7") is None
    assert [a["kind"] for a in alerts] == ["visit"] and cut == []


def test_a_login_kept_as_a_cookie_and_a_password_alarms_on_both():
    alerts = []
    fakes = [Login("reports.lab", "ana", "", "laptop-1", password_hash("minted")), Login("reports.lab", "ana", "", "laptop-1")]
    for order in (fakes, fakes[::-1]):
        s = SignIn([], order, alerts.append, [].append, secret=b"seed")
        s.sign_in("reports.lab", "ana", "minted", "x")
        s.valid("reports.lab", fake_session_token(b"seed", "reports.lab", "ana"), "x")
    assert [a["kind"] for a in alerts] == ["login", "fake-session"] * 2
