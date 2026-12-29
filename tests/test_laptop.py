import json
import random
import sqlite3
from pathlib import Path

from identity.laptop import plan, write_profile
from test_records import NOW

DATA = Path(__file__).parent / "data"
WORDS = ["invoice", "supplier", "audit", "shipment", "payroll", "budget", "contract", "ledger", "travel"]


def lab(fakes=60):
    return plan(real=5, fake=fakes, domain="corp.internal", user="ana.keller", laptop="LT-1", words=WORDS,
                secret=b"s", now=NOW)


def test_the_site_server_and_the_laptop_agree_on_every_login():
    p = lab()
    assert len(p.config["real"]) == 5 and len(p.config["fake"]) == 60 and len(p.saved) == 65
    served = {(h, u, pw) for h, u, pw, _ in p.config["real"] + p.config["fake"]}
    assert served == {(s.site.host, s.user, s.password) for s in p.saved}
    assert {s.user for s in p.saved} == {"ana.keller"} and len({s.password for s in p.saved}) == 65


def test_neither_name_nor_place_in_any_list_says_which_are_real():
    first, words_real, words_fake = 0, [], []
    for i in range(60):
        p = plan(5, 60, "corp.internal", "ana", "LT-1", WORDS, str(i).encode(), NOW)
        real = {h for h, *_ in p.config["real"]}
        first += p.saved[0].site.host in real
        words_real += [h.split(".")[0].count("-") for h in real]
        words_fake += [h.split(".")[0].count("-") for h, *_ in p.config["fake"]]
    assert first <= 14                          # 5 in 65 would be 4.6 of 60
    assert abs(sum(words_real) / len(words_real) - sum(words_fake) / len(words_fake)) < 0.1


def test_both_files_are_written_and_tell_the_same_story(tmp_path):
    for name, sample in (("History", "edge_history_sample.json"), ("Login Data", "edge_login_sample.json")):
        db = sqlite3.connect(tmp_path / name)
        for statement in json.loads((DATA / sample).read_text())["schema"]:
            db.execute(statement)
        db.commit()
    (tmp_path / "Network").mkdir()                         # Edge keeps Cookies under Default/Network
    cdb = sqlite3.connect(tmp_path / "Network" / "Cookies")
    cdb.executescript((DATA / "edge_cookies_schema.sql").read_text())
    cdb.commit()
    cdb.close()
    p = lab()
    write_profile(p, tmp_path, bytes(32))
    logins = sqlite3.connect(tmp_path / "Login Data").execute("select signon_realm, origin_url from logins").fetchall()
    history = {u for (u,) in sqlite3.connect(tmp_path / "History").execute("select url from urls")}
    assert len(logins) == 65
    for realm, page in logins:
        # a site in the history that was logged in to shows the page the password belongs to
        assert not any(u.startswith(realm) and "/login" in u and u != page for u in history)
    assert len({u.split("/")[2] for u in history}) > 20

    # a fake session cookie is planted for every login the history shows was used, and for no other
    from identity.stores import session_cookie
    used = [s for s in p.saved if session_cookie(s, p.secret)]
    planted = sqlite3.connect(tmp_path / "Network" / "Cookies").execute("select host_key, name from cookies").fetchall()
    assert len(planted) == len(used) > 0
    assert {h for h, _ in planted} == {s.site.host for s in used}
    assert all(n == dict((s.site.host, s.site.cookie) for s in used)[h] for h, n in planted)
