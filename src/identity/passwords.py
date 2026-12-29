"""Writes saved logins into an Edge password file as Edge 145 does (tests/data/edge_login_sample.json).
Real and fake ones go through here alike."""
import struct
from dataclasses import dataclass

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from world.seed import stream

from .edge import _micros
from .records import Record
from .sites import Site

EMPTY_LIST = b"\0\0\0\0"
# What Edge stores for a plain field after its name and type: no hints, no limits, visible, enabled.
FIELD_END = struct.pack("<16I", 0, 0xFFFFFFFF, 0, 0, 0, 1, 1, 1, 2, 0, 0, 0, 5, 0, 0, 0)


@dataclass(frozen=True)
class Saved:
    site: Site
    user: str
    password: str
    record: Record
    visits: list


def _text(data: bytes, length: int) -> bytes:
    return struct.pack("<I", length) + data + b"\0" * (-len(data) % 4)


def form_data(url, user_field, password_field) -> bytes:
    address = _text(url.encode(), len(url))
    out = struct.pack("<2I", 8, 0) + address * 2 + struct.pack("<I", 2)
    for name, kind in ((user_field, b"text"), (password_field, b"password")):
        out += struct.pack("<2I", 10, 0) + _text(name.encode("utf-16-le"), len(name)) + EMPTY_LIST
        out += _text(kind, len(kind)) + FIELD_END
    out += _text(b"null", 4)
    return struct.pack("<I", len(out)) + out


def _uses(login):
    """How often the password was typed, and when last. Many visits need no login, so this follows the
    history: its share of visits that began with one, over the whole life of the login."""
    entered = [v.visited_at for v in login.visits if v.transition == "form_submit"]
    if not entered:
        return 0, login.record.created_at
    share = len(entered) / len(login.visits)
    return max(len(entered), round(share * login.record.times_used)), max(entered)


def write(db, logins, key, secret):
    """db: a connection to a password file Edge made, holding no logins. key: the one that laptop's
    Edge encrypts with."""
    rng, cipher = stream(secret, "passwords", 0), AESGCM(key)
    for i, login in enumerate(sorted(logins, key=lambda x: x.record.created_at), 1):
        site, created = login.site, _micros(login.record.created_at)
        url = f"https://{site.host}{site.login_path}"
        uses, last = _uses(login)
        nonce = rng.randbytes(12)
        row = {"origin_url": url, "action_url": url, "username_element": site.fields[0], "username_value": login.user,
               "password_element": site.fields[1],
               "password_value": b"v10" + nonce + cipher.encrypt(nonce, login.password.encode(), None),
               "submit_element": "", "signon_realm": f"https://{site.host}/", "date_created": created,
               "blacklisted_by_user": 0, "scheme": 0, "password_type": 0, "times_used": uses,
               "form_data": form_data(url, *site.fields), "display_name": "", "icon_url": "", "federation_url": "",
               "skip_zero_click": 0, "generation_upload_status": 0, "possible_username_pairs": EMPTY_LIST, "id": i,
               "date_last_used": _micros(last) - rng.randrange(20_000, 900_000), "moving_blocked_for": EMPTY_LIST,
               "date_password_modified": created + rng.randrange(150, 600), "sender_email": "", "sender_name": "",
               "date_received": 0, "sharing_notification_displayed": 0, "keychain_identifier": b"",
               "sender_profile_image_url": "", "date_last_filled": 0, "actor_login_approved": 0}
        db.execute(f"insert into logins ({','.join(row)}) values ({','.join('?' * len(row))})", list(row.values()))
        db.execute("insert into logins_edge_extended values(?,'0',0,'',0)", (i,))
        db.execute("insert into breached values(?,?,0,0,0,'',0,0,'',0,0)", (url, login.user))
    db.commit()
