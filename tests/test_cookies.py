"""Fake session cookies planted into a real Edge Cookies DB (version 24, tests/data/edge_cookies_schema.sql).
The writer must satisfy every NOT NULL column and the unique index, keep the plaintext value empty like Edge,
and encrypt the token with the same v10/AES-GCM scheme the password store uses. One cookie per used login."""
import hashlib
import sqlite3
from datetime import timedelta
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from identity.cookies import write
from identity.passwords import Saved
from identity.records import Record
from identity.signin import fake_session_token
from identity.sites import Site
from identity.stores import session_cookie
from identity.traces import history
from test_records import NOW

SCHEMA = (Path(__file__).parent / "data/edge_cookies_schema.sql").read_text()
WORDS = ["invoice", "supplier", "audit", "shipment", "payroll", "budget"]
KEY = bytes(range(32))


def used(host="mail.lab", user="ana.keller"):
    site = Site(host, WORDS, b"s", None)
    rec = Record(host, NOW - timedelta(days=200), NOW - timedelta(hours=2), 300)
    return Saved(site, user, "correct-1234", rec,
                 history(rec, b"s", NOW, site.pages, (site.login_path, site.name)))


def db_with(*logins):
    db = sqlite3.connect(":memory:")
    db.row_factory = sqlite3.Row
    db.executescript(SCHEMA)
    write(db, list(logins), KEY, b"s")
    return db


def test_a_planted_cookie_fills_every_column_of_the_real_edge_schema():
    db = db_with(used())
    rows = db.execute("select * from cookies").fetchall()
    assert len(rows) == 1                                   # NOT NULL on every column held (insert ran)
    assert set(dict(rows[0]).keys()) == {r[1] for r in db.execute("pragma table_info(cookies)")}


def test_the_value_is_encrypted_v10_the_plaintext_column_is_empty_and_it_round_trips():
    saved = used()
    row = db_with(saved).execute("select * from cookies").fetchone()
    assert row["value"] == "" and row["encrypted_value"][:3] == b"v10"   # Edge: plaintext empty, blob in v10
    blob = row["encrypted_value"]
    value = AESGCM(KEY).decrypt(blob[3:15], blob[15:], None)
    assert value[:32] == hashlib.sha256(saved.site.host.encode()).digest()          # without it Edge deletes the cookie
    assert value[32:].decode() == fake_session_token(b"s", saved.site.host, saved.user)  # what the service recognises


def test_name_host_dates_and_flags_match_the_record_projection():
    saved = used()
    row = db_with(saved).execute("select * from cookies").fetchone()
    from identity.edge import _micros
    ck = session_cookie(saved, b"s")
    assert row["name"] == ck["name"] == saved.site.cookie
    assert row["host_key"] == ck["host"] == saved.site.host
    assert row["creation_utc"] == _micros(ck["created"]) and row["expires_utc"] == _micros(ck["expires"])
    assert row["is_secure"] == 1 and row["is_httponly"] == 1 and row["is_persistent"] == 1 and row["has_expires"] == 1
    assert row["samesite"] == 1 and row["source_scheme"] == 2 and row["source_port"] == 443


def test_a_never_used_login_plants_no_cookie():
    site = Site("mail.lab", WORDS, b"s", None)
    rec = Record("mail.lab", NOW - timedelta(days=50), NOW - timedelta(days=50), 0)
    db = db_with(Saved(site, "ben", "pw", rec, []))         # no visits -> never signed in
    assert db.execute("select count(*) from cookies").fetchone()[0] == 0


def test_two_sites_plant_two_cookies_without_colliding_on_the_unique_index():
    db = db_with(used("mail.lab"), used("wiki.lab"))
    assert db.execute("select count(*) from cookies").fetchone()[0] == 2
