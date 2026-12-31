"""Who is calling the controller (package 1.1). A laptop joins once with a code the operator issued, and from
then on is known by its identity: it can only see and change its own fakes, whatever a message claims."""
import http.client
import json
import os
import ssl
import subprocess
import threading
from pathlib import Path

import pytest

from identity.controller import Controller
from identity.enrolment import dispatch, server
from identity.signin import Login, SignIn, password_hash
from identity.tls import certificate, pin

HASH = password_hash("minted")
SECRET = bytes.fromhex("00112233445566778899aabbccddeeff")


@pytest.fixture
def c(tmp_path):
    return Controller(tmp_path / "journal")


def join(c, laptop):
    status, reply = dispatch(c, SECRET, "POST", "/join", {"code": c.invite(laptop)})
    assert status == 200 and reply["laptop"] == laptop
    return reply["identity"]


def fake(i, service="mail.lab", **more):
    return {"id": i, "store": "cookies", "service": service, "user": "ana", **more}


def enrol(c, who, *fakes, **more):
    return dispatch(c, SECRET, "POST", "/enrol", {"fakes": list(fakes), **more}, identity=who)


# --- joining ---------------------------------------------------------------
def test_a_code_works_once(c):
    code = c.invite("LT-1")
    assert dispatch(c, SECRET, "POST", "/join", {"code": code})[0] == 200
    assert dispatch(c, SECRET, "POST", "/join", {"code": code})[0] == 403


def test_a_code_expires(tmp_path):
    now = [1000.0]
    c = Controller(tmp_path / "journal", clock=lambda: now[0])
    code = c.invite("LT-1", lasts=60)
    now[0] += 60
    assert dispatch(c, SECRET, "POST", "/join", {"code": code})[0] == 403


def test_a_wrong_or_missing_code_is_refused(c):
    c.invite("LT-1")
    for code in ("guess", "", None, 7, ["x"]):
        assert dispatch(c, SECRET, "POST", "/join", {"code": code})[0] in (400, 403)


def test_joining_again_replaces_the_old_identity(c):
    old = join(c, "LT-1")
    new = join(c, "LT-1")
    assert dispatch(c, SECRET, "GET", "/orders", None, identity=old)[0] == 401
    assert dispatch(c, SECRET, "GET", "/orders", None, identity=new)[0] == 200


def test_an_unused_code_does_not_disturb_the_laptop(c):
    who = join(c, "LT-1")
    c.invite("LT-1")
    assert dispatch(c, SECRET, "GET", "/orders", None, identity=who)[0] == 200


def test_identities_and_open_codes_survive_a_restart_but_are_not_written_down(tmp_path):
    c = Controller(tmp_path / "journal")
    who, code = join(c, "LT-1"), c.invite("LT-2")
    written = (tmp_path / "journal").read_text()
    assert who not in written and code not in written
    back = Controller(tmp_path / "journal")
    assert back.laptop_of(who) == "LT-1"
    assert dispatch(back, SECRET, "POST", "/join", {"code": code})[1]["laptop"] == "LT-2"


# --- nobody without an identity -------------------------------------------
@pytest.mark.parametrize("identity", [None, "", "made-up"])
@pytest.mark.parametrize("method,path,body", [
    ("POST", "/enrol", {"fakes": []}), ("POST", "/planted", {"handles": {"a1": "9"}}),
    ("POST", "/forget", {"ids": ["a1"]}), ("GET", "/orders", None)])
def test_a_stranger_gets_nothing(c, identity, method, path, body):
    enrol(c, join(c, "LT-1"), fake("a1"))
    c.schedule_remove(["a1"])
    status, reply = dispatch(c, SECRET, method, path, body, identity=identity)
    assert status == 401 and "a1" not in str(reply)
    assert c.is_planted("a1") and c.handle_of("a1") is None


# --- the laptop comes from the identity -----------------------------------
def test_the_record_carries_the_callers_laptop(c):
    assert enrol(c, join(c, "LT-1"), fake("a1"))[0] == 200
    assert c.planted["a1"]["laptop"] == "LT-1"


def test_a_laptop_name_in_the_message_is_ignored(c):
    join(c, "LT-2")
    enrol(c, join(c, "LT-1"), fake("a1", laptop="LT-2"), laptop="LT-2")
    assert c.planted["a1"]["laptop"] == "LT-1"


def test_only_descriptors_are_recorded(c):
    status, _ = enrol(c, join(c, "LT-1"), fake("a1", cookie_value="abc"))
    assert status == 400 and not c.is_planted("a1")


# --- only its own fakes ----------------------------------------------------
def test_another_laptop_cannot_forget_or_report_a_fake(c):
    one, two = join(c, "LT-1"), join(c, "LT-2")
    enrol(c, one, fake("a1"))
    assert dispatch(c, SECRET, "POST", "/forget", {"ids": ["a1"]}, identity=two)[0] == 403
    assert dispatch(c, SECRET, "POST", "/planted", {"handles": {"a1": "9"}}, identity=two)[0] == 403
    assert c.is_planted("a1") and c.handle_of("a1") is None


def test_a_fake_that_is_not_yours_and_one_that_does_not_exist_look_the_same(c):
    one, two = join(c, "LT-1"), join(c, "LT-2")
    enrol(c, one, fake("a1"))
    assert (dispatch(c, SECRET, "POST", "/forget", {"ids": ["a1"]}, identity=two)
            == dispatch(c, SECRET, "POST", "/forget", {"ids": ["zz"]}, identity=two))


def test_one_foreign_id_refuses_the_whole_batch(c):
    one, two = join(c, "LT-1"), join(c, "LT-2")
    enrol(c, one, fake("a1"))
    enrol(c, two, fake("b1", "wiki.lab"))
    assert dispatch(c, SECRET, "POST", "/forget", {"ids": ["b1", "a1"]}, identity=two)[0] == 403
    assert c.is_planted("a1") and c.is_planted("b1")


def test_orders_shows_only_the_callers_fakes(c):
    one, two = join(c, "LT-1"), join(c, "LT-2")
    enrol(c, one, fake("a1"), fake("a2", "wiki.lab"))
    enrol(c, two, fake("b1", "git.lab"))
    c.schedule_remove(["a1", "b1"])
    c.schedule_refresh(["a2"])
    mine = dispatch(c, SECRET, "GET", "/orders", None, identity=two)[1]
    assert [o["id"] for o in mine["remove"]] == ["b1"] and mine["refresh"] == []


def test_a_known_id_cannot_be_enrolled_again(c):
    one, two = join(c, "LT-1"), join(c, "LT-2")
    enrol(c, one, fake("a1"))
    for who in (one, two):
        assert enrol(c, who, fake("a1", "other.lab"))[0] == 409
    assert c.planted["a1"]["service"] == "mail.lab" and c.planted["a1"]["laptop"] == "LT-1"


def test_an_id_twice_in_one_batch_is_refused(c):
    assert enrol(c, join(c, "LT-1"), fake("a1"), fake("a1", "wiki.lab"))[0] == 409


def test_a_login_already_on_another_laptop_is_refused(c):
    # Its use would name the wrong laptop: a site knows a fake only by service and user.
    one, two = join(c, "LT-1"), join(c, "LT-2")
    enrol(c, one, fake("a1"))
    assert enrol(c, two, fake("b1"))[0] == 409
    assert not c.is_planted("b1")
    assert enrol(c, one, {**fake("a2"), "store": "passwords", "password_hash": HASH})[0] == 200


# --- forgetting switches an alarm off, so it needs a reason ----------------
def test_a_failed_plant_can_be_forgotten(c):
    who = join(c, "LT-1")
    enrol(c, who, fake("a1"))
    assert dispatch(c, SECRET, "POST", "/forget", {"ids": ["a1"]}, identity=who)[0] == 200
    assert not c.is_planted("a1")


def test_a_planted_fake_can_be_forgotten_only_once_ordered_out(c):
    who = join(c, "LT-1")
    enrol(c, who, fake("a1"))
    assert dispatch(c, SECRET, "POST", "/planted", {"handles": {"a1": "9"}}, identity=who)[0] == 200
    assert dispatch(c, SECRET, "POST", "/forget", {"ids": ["a1"]}, identity=who)[0] == 403
    assert c.is_planted("a1")
    c.schedule_remove(["a1"])
    assert dispatch(c, SECRET, "POST", "/forget", {"ids": ["a1"]}, identity=who)[0] == 200
    assert not c.is_planted("a1") and c.handle_of("a1") is None


@pytest.mark.parametrize("path,body", [
    ("/forget", {"ids": "a1"}), ("/forget", {"ids": [["a1"]]}), ("/forget", ["a1"]),
    ("/planted", {"handles": ["a1"]}), ("/planted", {"handles": {"a1": {"x": 1}}}),
    ("/enrol", {"fakes": "a1"}), ("/enrol", {"fakes": [{"id": "a2"}]}),
    ("/enrol", {"fakes": [{"id": ["a2"], "store": "cookies", "service": "s", "user": "u"}]}),
    ("/enrol", {"fakes": [{"id": "a2", "store": "nonsense", "service": "s", "user": "u"}]})])
def test_a_malformed_message_is_refused_and_changes_nothing(c, path, body):
    who = join(c, "LT-1")
    enrol(c, who, fake("a1"))
    before = c.path.read_text()
    assert dispatch(c, SECRET, "POST", path, body, identity=who)[0] == 400
    assert c.path.read_text() == before


# --- what B's review of the first version found ----------------------------
def password(i, hashed=HASH, **more):
    return {**fake(i, "hr.lab"), "store": "passwords", "password_hash": hashed, **more}


@pytest.mark.parametrize("hashed", [
    None, "", "nonsense", "scrypt$x", HASH.replace("$1$", "$1024$", 1), HASH.replace("16384", "2"),
    HASH.replace("scrypt", "bcrypt"), HASH + "$x", HASH[:-8], HASH.rsplit("$", 1)[0] + "$", HASH + "\n",
    "scrypt$16384$8$1$AAAA$" + HASH.rsplit("$", 1)[1]])
@pytest.mark.parametrize("store", ["passwords", "credential_manager"])
def test_a_password_fake_needs_a_hash_that_can_alarm_and_costs_what_we_agreed(c, store, hashed):
    f = password("a1", hashed, store=store)
    if hashed is None:
        del f["password_hash"]
    assert enrol(c, join(c, "LT-1"), f)[0] == 400 and not c.is_planted("a1")


def test_a_cookie_fake_has_no_hash(c):
    assert enrol(c, join(c, "LT-1"), fake("a1", password_hash=HASH))[0] == 400


@pytest.mark.parametrize("store", [["cookies"], {"a": 1}, None, 7])
def test_a_store_that_is_not_a_name_is_malformed(c, store):
    assert enrol(c, join(c, "LT-1"), {**fake("a1"), "store": store})[0] == 400


@pytest.mark.parametrize("taken", ["ERP.co", "erp.co.", "Erp.Co."])
def test_a_site_name_is_the_same_however_it_is_written(c, taken):
    one, two = join(c, "LT-1"), join(c, "LT-2")
    assert enrol(c, one, fake("a1", "erp.co"))[0] == 200
    assert enrol(c, two, fake("b1", taken))[0] in (400, 409) and not c.is_planted("b1")


def test_a_site_is_recorded_as_the_browser_will_ask_for_it(c):
    enrol(c, join(c, "LT-1"), fake("a1", "ERP.co"))
    assert c.planted["a1"]["service"] == "erp.co"


@pytest.mark.parametrize("service", ["a b", "a/b", "a:80", "-", "a..b", ".a", "a\x00", "é.lab", "x" * 300])
def test_a_site_that_is_not_a_host_name_is_malformed(c, service):
    assert enrol(c, join(c, "LT-1"), fake("a1", service))[0] == 400


def test_a_second_hash_for_a_login_does_not_silence_the_first(c):
    # One login in two stores is two passwords for one name. Using either is using a fake.
    who, touches = join(c, "LT-1"), []
    assert enrol(c, who, password("a1", password_hash("planted")))[0] == 200
    assert enrol(c, who, password("a2", password_hash("the intruder's own"), store="credential_manager"))[0] == 200
    fakes = [Login(r["service"], r["user"], "", r["laptop"], r["password_hash"]) for r in c.planted.values()]
    signin = SignIn([], fakes, touches.append, lambda laptop: None)
    signin.sign_in("hr.lab", "ana", "planted", "203.0.113.7")
    signin.sign_in("hr.lab", "ana", "the intruder's own", "203.0.113.7")
    assert [t["kind"] for t in touches] == ["login", "login"]


def test_a_login_has_one_entry_per_store(c):
    # Otherwise an intruder could enrol a thousand hashes for one name, all worked through at each sign-in.
    who = join(c, "LT-1")
    assert enrol(c, who, password("a1"))[0] == 200
    assert enrol(c, who, password("a2"))[0] == 409
    assert enrol(c, who, fake("b1"), fake("b2"))[0] == 409


# --- over TLS --------------------------------------------------------------
def test_the_certificate_is_kept_and_its_key_is_private(tmp_path):
    cert, key = certificate(tmp_path / "tls", "control.corp.example")
    first = pin(cert)
    assert len(first) == 64 and key.stat().st_mode & 0o077 == 0
    assert pin(certificate(tmp_path / "tls", "control.corp.example")[0]) == first


def test_join_then_enrol_over_tls_and_plain_http_gets_nothing(c, tmp_path):
    cert, key = certificate(tmp_path / "tls", "localhost")
    web = server(c, SECRET, ("127.0.0.1", 0), cert, key)
    threading.Thread(target=web.serve_forever, daemon=True).start()
    port = web.server_address[1]
    trust = ssl.create_default_context(cafile=cert)

    def call(method, path, body=None, identity=None):
        conn = http.client.HTTPSConnection("localhost", port, timeout=5, context=trust)
        headers = {"Authorization": f"Bearer {identity}"} if identity else {}
        try:
            conn.request(method, path, json.dumps(body) if body else None, headers)
            reply = conn.getresponse()
            return reply.status, json.loads(reply.read())
        finally:
            conn.close()
    try:
        status, reply = call("POST", "/join", {"code": c.invite("LT-1")})
        assert status == 200
        assert call("POST", "/enrol", {"fakes": [fake("a1")]})[0] == 401
        assert call("POST", "/enrol", {"fakes": [fake("a1")]}, reply["identity"])[0] == 200
        assert c.planted["a1"]["laptop"] == "LT-1"
        plain = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        with pytest.raises((http.client.HTTPException, OSError)):
            plain.request("GET", "/orders")
            plain.getresponse()
        plain.close()
    finally:
        web.shutdown()
        web.server_close()


def test_the_real_agent_client_against_the_real_controller(c, tmp_path):
    cert, key = certificate(tmp_path / "tls", "control.corp.example")
    web = server(c, SECRET, ("127.0.0.1", 0), cert, key)
    threading.Thread(target=web.serve_forever, daemon=True).start()
    try:
        ran = subprocess.run(
            ["go", "test", "-count=1", "-v", "-tags", "realcontroller", "-run", "TestAgainstTheRealController", "./enrol"],
            cwd=Path(__file__).parents[1] / "agent", capture_output=True, text=True,
            env={**os.environ, "REAL_CONTROLLER": f"https://127.0.0.1:{web.server_address[1]}",
                 "REAL_PIN": pin(cert), "REAL_CODE": c.invite("LT-1")})
    finally:
        web.shutdown()
        web.server_close()
    assert "--- PASS: TestAgainstTheRealController" in ran.stdout, ran.stdout + ran.stderr
    assert [(r["service"], r["laptop"]) for r in c.planted.values()] == [("mail.lab", "LT-1")]
