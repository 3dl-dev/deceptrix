import json
import sqlite3
from datetime import timedelta
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from identity.passwords import Saved, form_data, write
from identity.records import Record
from identity.sites import Site
from identity.traces import history
from test_records import NOW

SAMPLE = json.loads((Path(__file__).parent / "data/edge_login_sample.json").read_text())
WORDS = ["invoice", "supplier", "audit", "shipment", "payroll", "budget"]
KEY = bytes(range(32))


def saved(host="mail.lab", used=300):
    site = Site(host, WORDS, b"s", None)
    record = Record(host, NOW - timedelta(days=200), NOW - timedelta(hours=2), used)
    return Saved(site, "ana.keller", "correct-1234", record,
                 history(record, b"s", NOW, site.pages, (site.login_path, site.name)))


def file(*logins):
    db = sqlite3.connect(":memory:")
    db.row_factory = sqlite3.Row
    for statement in SAMPLE["schema"]:
        db.execute(statement)
    write(db, list(logins), KEY, b"s")
    return db


def test_the_form_edge_remembers_is_byte_for_byte_edges():
    row = SAMPLE["login"]
    assert form_data(row["origin_url"], row["username_element"], row["password_element"]).hex() == row["form_data"]["hex"]


def test_a_saved_login_has_every_field_as_edge_writes_it():
    ours, edge = dict(file(saved()).execute("select * from logins").fetchone()), SAMPLE["login"]
    assert ours.keys() == edge.keys()
    free = {"origin_url", "action_url", "username_element", "password_element", "signon_realm", "date_created",
            "times_used", "form_data", "date_last_used", "date_password_modified", "password_value"}
    for name in ours.keys() - free:
        want = edge[name]
        assert ours[name] == (bytes.fromhex(want["hex"]) if isinstance(want, dict) else want), name
    assert ours["password_value"][:3] == b"v10" and len(ours["password_value"]) == 3 + 12 + len("correct-1234") + 16
    assert 0 < ours["date_password_modified"] - ours["date_created"] < 1000


def test_the_password_can_be_read_with_the_laptops_key():
    value = file(saved()).execute("select password_value from logins").fetchone()[0]
    assert AESGCM(KEY).decrypt(value[3:15], value[15:], None) == b"correct-1234"


def test_the_password_was_last_used_when_the_history_shows_a_login():
    from identity.edge import _micros
    s = saved()
    logins = [v.visited_at for v in s.visits if v.transition == "form_submit"]
    row = file(s).execute("select * from logins").fetchone()
    assert logins and 0 < _micros(max(logins)) - row["date_last_used"] < 2_000_000
    assert len(logins) <= row["times_used"] <= s.record.times_used


def test_order_in_the_file_follows_when_each_was_saved():
    a, b = saved("a.lab"), saved("b.lab")
    late = Saved(a.site, a.user, a.password, Record("a.lab", NOW - timedelta(days=1), NOW, 2), [])
    db = file(late, b)
    assert [r[0] for r in db.execute("select signon_realm from logins order by id")] == ["https://b.lab/", "https://a.lab/"]
    for table in ("logins_edge_extended", "breached"):
        assert db.execute(f"select count(*) from {table}").fetchone()[0] == 2
