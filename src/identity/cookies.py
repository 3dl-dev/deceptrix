"""Plants fake session cookies into an Edge Cookies DB (tests/data/edge_cookies_schema.sql, version 24).

The value is encrypted with the same OSCrypt `v10`/AES-GCM scheme the password store uses (edge/passwords),
so the same public harvester an attacker runs recovers it the same way -- which is what K3 verified for the
password store. The plaintext `value` column is left empty, as Edge does for an encrypted cookie. One cookie
per used login; a never-used login carries no live session, so it plants nothing (stores.session_cookie).

Live-Edge harvest verification (a cookie-store K3: plant with this writer into a real Edge, recover with the
attacker's harvester) is still owed, exactly as the password store was confirmed against a real Edge file.
"""
import hashlib

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from world.seed import stream

from .edge import _micros
from .stores import session_cookie

# Chromium CookieSameSite: -1 unspecified, 0 none, 1 lax, 2 strict.
SAMESITE = {"none": 0, "lax": 1, "strict": 2}


def _encrypt(cipher, nonce, host, text):
    """Edge's v10 blob: the tag "v10", the GCM nonce, then the AES-GCM ciphertext. Unlike a password, a cookie's value
    has the SHA-256 of its host in front (store version 24); Edge deletes one without it at its next start."""
    return b"v10" + nonce + cipher.encrypt(nonce, hashlib.sha256(host.encode()).digest() + text.encode(), None)


def write(db, logins, key, secret):
    """db: a connection to a Cookies file Edge made, holding no cookies. key: that laptop's Edge cookie key.
    logins: the saved logins (real and fake alike); we plant a session cookie only for the used ones."""
    rng, cipher = stream(secret, "cookies", 0), AESGCM(key)
    planted = (session_cookie(s, secret) for s in sorted(logins, key=lambda x: x.record.created_at))
    for c in (c for c in planted if c):
        nonce = rng.randbytes(12)
        row = {"creation_utc": _micros(c["created"]), "host_key": c["host"], "top_frame_site_key": "",
               "name": c["name"], "value": "", "encrypted_value": _encrypt(cipher, nonce, c["host"], c["value"]),
               "path": "/", "expires_utc": _micros(c["expires"]),
               "is_secure": 1 if c["secure"] else 0, "is_httponly": 1 if c["http_only"] else 0,
               "last_access_utc": _micros(c["last_access"]), "has_expires": 1, "is_persistent": 1,
               "priority": 1, "samesite": SAMESITE[c["same_site"].lower()], "source_scheme": 2,
               "source_port": 443, "last_update_utc": _micros(c["created"]) + rng.randrange(2, 30), "source_type": 1,
               "has_cross_site_ancestor": 1, "is_edgelegacycookie": 0, "browser_provenance": 0}
        db.execute(f"insert into cookies ({','.join(row)}) values ({','.join('?' * len(row))})",
                   list(row.values()))
    db.commit()
