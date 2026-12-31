"""The real-vs-fake touch classification (CONTRACTS §3/§4), the piece the whole detector turns on:
a touch of a real system must NEVER be reported, and every touch of a decoy MUST be — as the right kind.

- `login`  = a fake's own username AND password.            -> alarm, cut the laptop.
- `visit`  = a GET of a decoy site, OR a wrong password on   -> warn; user is null. One does not cut, but
             a fake username.                                   repeated wrong passwords cut the source.
A real login, a real page view, and a real user's own typo (on a real name) are not touches at all.
"""
import time

from identity.signin import Login, SignIn
from identity.sites import Site

WORDS = ["invoice", "supplier", "audit", "ledger", "budget", "travel", "claims"]
SECRET = b"seed-seed-seed-00"


def harness(delay=0.0):
    touches, cut = [], []
    real = [Login("real.corp.example", "ana", "real-pw", "LT-1")]
    fake = [Login("decoy.corp.example", "ana", "fake-pw", "LT-1")]
    signin = SignIn(real, fake, touches.append, cut.append, delay)
    return touches, cut, signin


# --- SignIn: login-form credential touches -------------------------------------------------------

def test_a_real_login_is_not_a_touch():
    touches, cut, signin = harness()
    assert signin.sign_in("real.corp.example", "ana", "real-pw", "1.2.3.4") is not None
    assert touches == [] and cut == []


def test_a_real_users_wrong_password_is_not_a_touch():
    touches, cut, signin = harness()
    assert signin.sign_in("real.corp.example", "ana", "WRONG", "1.2.3.4") is None
    assert touches == [] and cut == []


def test_a_fake_login_is_a_login_touch_and_cuts():
    touches, cut, signin = harness()                      # instant cut
    assert signin.sign_in("decoy.corp.example", "ana", "fake-pw", "9.9.9.9") is None
    assert len(touches) == 1
    t = touches[0]
    assert t["kind"] == "login" and t["service"] == "decoy.corp.example" and t["user"] == "ana"
    assert t["source"] == "9.9.9.9" and t["laptop"] == "LT-1"      # laptop from the fake, not the source
    assert cut == ["LT-1"]


def test_a_wrong_password_on_a_fake_username_is_a_visit_but_does_not_cut_on_the_first():
    # A fake username is itself a signal (CONTRACTS line 58): a wrong password raises a visit (Warn). But
    # people fat-finger, so one attempt only warns; repeats escalate (next test).
    touches, cut, signin = harness()
    assert signin.sign_in("decoy.corp.example", "ana", "WRONG", "9.9.9.9") is None
    assert len(touches) == 1
    t = touches[0]
    assert t["kind"] == "visit" and t["user"] is None           # a visit carries no user
    assert t["service"] == "decoy.corp.example" and t["laptop"] == "LT-1" and t["source"] == "9.9.9.9"
    assert cut == []                                            # typo tolerance: no cut on the first


def test_repeated_wrong_passwords_on_a_fake_username_cut_the_source():
    touches, cut, signin = harness()                            # delay 0, default escalate threshold 3
    for i in range(3):
        assert signin.sign_in("decoy.corp.example", "ana", f"WRONG{i}", "9.9.9.9") is None
    assert [t["kind"] for t in touches] == ["visit", "visit", "visit"]   # every attempt warned
    assert signin.blocked == {"9.9.9.9"} and cut == []          # the third crossed the threshold
    assert signin.sign_in("real.corp.example", "ana", "real-pw", "9.9.9.9") is None  # the source is cut now
    assert signin.sign_in("real.corp.example", "ana", "real-pw", "1.2.3.4")          # the fake's owner is not


def test_the_escalation_threshold_is_configurable():
    from identity.signin import Login, SignIn
    touches, cut = [], []
    real = [Login("real.corp.example", "ana", "real-pw", "LT-1")]
    fake = [Login("decoy.corp.example", "ana", "fake-pw", "LT-1")]
    signin = SignIn(real, fake, touches.append, cut.append, 0.0, escalate=5)
    for i in range(4):
        signin.sign_in("decoy.corp.example", "ana", f"x{i}", "s")
    assert signin.blocked == set()                              # four warnings, still under 5
    signin.sign_in("decoy.corp.example", "ana", "x4", "s")
    assert signin.blocked == {"s"} and cut == []                # the fifth cuts


def test_an_unknown_username_is_not_a_touch():
    touches, cut, signin = harness()
    assert signin.sign_in("decoy.corp.example", "stranger", "whatever", "9.9.9.9") is None
    assert touches == [] and cut == []


# --- Decoy site: GET visits ----------------------------------------------------------------------

def test_a_get_of_a_decoy_site_is_a_visit():
    touches, cut, signin = harness()
    decoy = Site("decoy.corp.example", WORDS, SECRET, signin, on_visit=touches.append, laptop="LT-1")
    status, _, _ = decoy.respond("GET", "/", {}, "", "9.9.9.9")
    assert len(touches) == 1
    t = touches[0]
    assert t["kind"] == "visit" and t["user"] is None and t["service"] == "decoy.corp.example"
    assert t["laptop"] == "LT-1" and t["source"] == "9.9.9.9" and cut == []


def test_a_real_site_get_is_not_a_touch():
    touches, cut, signin = harness()
    real = Site("real.corp.example", WORDS, SECRET, signin)     # no on_visit: a real company site
    real.respond("GET", "/", {}, "", "1.2.3.4")
    assert touches == []


def test_a_decoy_login_post_does_not_double_count():
    # The POST to the login form is scored by SignIn (login/visit); the site must not also emit a visit.
    touches, cut, signin = harness()
    decoy = Site("decoy.corp.example", WORDS, SECRET, signin, on_visit=touches.append, laptop="LT-1")
    decoy.respond("POST", decoy.login_path,
                  {}, f"{decoy.fields[0]}=ana&{decoy.fields[1]}=fake-pw", "9.9.9.9")
    assert [t["kind"] for t in touches] == ["login"]            # exactly one, from SignIn
