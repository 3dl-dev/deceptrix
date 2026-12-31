"""The controller's enrolment endpoint (CONTRACTS §2 transport): the agent POSTs the fakes it planted, the
controller records them and hands each cookie fake its seed-derived decoy token (the one secret handed
back); /planted records native handles; /forget drops failures; /orders is the refresh/remove poll.
The install secret never leaves the controller -- only the per-fake token derived from it does."""
import http.client
import json
import ssl
import threading

from identity.controller import Controller
from identity import enrolment
from identity.enrolment import server
from identity.signin import fake_session_token, password_hash
from identity.sites import cookie_name, login_form
from identity.tls import certificate

HASH = password_hash("minted")
SECRET = bytes.fromhex("00112233445566778899aabbccddeeff")


def _c(tmp_path):
    return Controller(tmp_path / "journal")


def _identity(c):
    return c.join(c.invite("LT-1"))[1]


def dispatch(c, *call, **more):
    """A call from the laptop LT-1, which has joined."""
    return enrolment.dispatch(c, *call, identity=_identity(c), **more)


def test_enrol_accepts_a_batch_and_marks_them_planted(tmp_path):
    c = _c(tmp_path)
    fakes = [{"id": "a1", "store": "cookies", "service": "mail.lab", "user": "ana", "laptop": "LT-1"},
             {"id": "a2", "store": "passwords", "service": "git.lab", "user": "ana", "laptop": "LT-1",
              "password_hash": HASH}]
    status, resp = dispatch(c, SECRET, "POST", "/enrol", {"laptop": "LT-1", "user": "ana", "fakes": fakes})
    assert status == 200 and resp["accepted"] is True
    assert resp["ids"] == ["a1", "a2"]
    assert c.is_planted("a1") and c.is_planted("a2")


def test_enrol_returns_a_token_only_for_cookie_fakes_matching_signin(tmp_path):
    c = _c(tmp_path)
    fakes = [{"id": "a1", "store": "cookies", "service": "mail.lab", "user": "ana", "laptop": "LT-1"},
             {"id": "a2", "store": "passwords", "service": "git.lab", "user": "ana", "laptop": "LT-1",
              "password_hash": HASH}]
    _, resp = dispatch(c, SECRET, "POST", "/enrol", {"fakes": fakes})
    # the cookie fake gets exactly the token SignIn recomputes on login, so riding it trips the alarm
    assert resp["tokens"] == {"a1": fake_session_token(SECRET, "mail.lab", "ana")}
    assert "a2" not in resp["tokens"]           # password fakes need nothing back


def test_enrol_returns_the_seed_derived_cookie_name_per_cookie_fake(tmp_path):
    c = _c(tmp_path)
    fakes = [{"id": "a1", "store": "cookies", "service": "mail.lab", "user": "ana", "laptop": "LT-1"},
             {"id": "a2", "store": "passwords", "service": "git.lab", "user": "ana", "laptop": "LT-1",
              "password_hash": HASH}]
    _, resp = dispatch(c, SECRET, "POST", "/enrol", {"fakes": fakes})
    # the agent must plant the cookie under the NAME the decoy site will read -- seed-derived, not guessable.
    # The controller returns name+token together per cookie fake so a wrong local guess can't no-op the ride.
    assert resp["cookies"] == {
        "a1": {"name": cookie_name("mail.lab", SECRET),
               "token": fake_session_token(SECRET, "mail.lab", "ana")}}
    assert "a2" not in resp["cookies"]                          # password fakes carry no cookie
    # the flat tokens map stays as a deprecated alias for one release so the current agent never breaks
    assert resp["tokens"] == {"a1": fake_session_token(SECRET, "mail.lab", "ana")}


def test_enrol_returns_the_assembled_login_form_per_password_fake(tmp_path):
    c = _c(tmp_path)
    fakes = [{"id": "a1", "store": "cookies", "service": "mail.lab", "user": "ana", "laptop": "LT-1"},
             {"id": "a2", "store": "passwords", "service": "git.lab", "user": "ana", "laptop": "LT-1",
              "password_hash": HASH}]
    _, resp = dispatch(c, SECRET, "POST", "/enrol", {"fakes": fakes}, origin_of=lambda s: f"http://{s}")
    # the password fake gets the fully-assembled form the agent plants verbatim (origin from the serve layer,
    # path + fields seed-derived) -- a single source, so no assembly drift on the agent side.
    assert resp["logins"] == {"a2": login_form("git.lab", SECRET, "http://git.lab")}
    assert "a1" not in resp["logins"]           # cookie fakes carry no login form
    assert "a2" not in resp["cookies"]          # and password fakes carry no cookie / token


def test_enrol_defaults_the_login_origin_to_https(tmp_path):
    c = _c(tmp_path)
    fakes = [{"id": "a2", "store": "passwords", "service": "git.lab", "user": "ana", "laptop": "LT-1",
              "password_hash": HASH}]
    _, resp = dispatch(c, SECRET, "POST", "/enrol", {"fakes": fakes})   # no origin_of -> product default
    assert resp["logins"]["a2"]["origin_url"].startswith("https://git.lab")


def test_enrol_rejects_a_record_carrying_a_credential(tmp_path):
    c = _c(tmp_path)
    fakes = [{"id": "a1", "store": "passwords", "service": "git.lab", "user": "ana", "password": "hunter2"}]
    status, resp = dispatch(c, SECRET, "POST", "/enrol", {"fakes": fakes})
    assert status == 400 and resp["accepted"] is False
    assert not c.is_planted("a1")               # nothing enrolled when the batch is rejected


def test_planted_records_handles(tmp_path):
    c = _c(tmp_path)
    c.enrol([{"id": "a1", "store": "cookies", "service": "m.lab", "user": "ana", "laptop": "LT-1"}])
    status, resp = dispatch(c, SECRET, "POST", "/planted",
                            {"laptop": "LT-1", "user": "ana", "handles": {"a1": "42"}})
    assert status == 200 and resp["ok"] is True
    assert c.handle_of("a1") == "42"


def test_forget_drops_ids(tmp_path):
    c = _c(tmp_path)
    c.enrol([{"id": "a1", "store": "cookies", "service": "m.lab", "user": "ana", "laptop": "LT-1"}])
    status, resp = dispatch(c, SECRET, "POST", "/forget", {"ids": ["a1"]})
    assert status == 200 and resp["ok"] is True and not c.is_planted("a1")


def test_orders_reports_the_controllers_planted_fake_lifecycle(tmp_path):
    c = _c(tmp_path)
    c.enrol([{"id": "a1", "store": "cookies", "service": "m.lab", "user": "ana", "laptop": "LT-1"}])
    c.record_handles({"a1": "7"})
    assert dispatch(c, SECRET, "GET", "/orders", None)[1] == {"refresh": [], "remove": []}
    c.schedule_remove(["a1"])
    status, resp = dispatch(c, SECRET, "GET", "/orders", None)
    assert status == 200 and resp == {"refresh": [], "remove": [{"id": "a1", "store": "cookies", "handle": "7"}]}


def test_unknown_endpoint_and_malformed_bodies(tmp_path):
    c = _c(tmp_path)
    assert dispatch(c, SECRET, "POST", "/nope", {})[0] == 404
    assert dispatch(c, SECRET, "POST", "/enrol", None)[0] == 400            # body missing
    assert dispatch(c, SECRET, "POST", "/planted", {"laptop": "x"})[0] == 400  # no handles field


def test_http_round_trip(tmp_path):
    c = _c(tmp_path)
    srv = server(c, SECRET, ("127.0.0.1", 0), *certificate(tmp_path / "tls", "localhost"))   # loopback only
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        conn = http.client.HTTPSConnection(
            "localhost", port, timeout=5, context=ssl.create_default_context(cafile=tmp_path / "tls/cert.pem"))
        payload = json.dumps({"fakes": [{"id": "a1", "store": "cookies", "service": "m.lab",
                                         "user": "ana", "laptop": "LT-1"}]})
        conn.request("POST", "/enrol", payload, {"Content-Type": "application/json", "Authorization": f"Bearer {_identity(c)}"})
        r = conn.getresponse()
        assert r.status == 200
        resp = json.loads(r.read())
        assert resp["accepted"] is True
        assert resp["tokens"]["a1"] == fake_session_token(SECRET, "m.lab", "ana")
        conn.close()
    finally:
        srv.shutdown()
        srv.server_close()
        t.join(timeout=5)
    assert c.is_planted("a1")
