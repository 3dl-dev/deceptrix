"""CONTRACTS §2 fake-password hash: scrypt, salted, interoperable with the Go agent's hash, verified by
the controller without ever holding a usable password."""
import base64
import hashlib
import re
import time

from identity.signin import password_hash, verify_password


def test_hash_verify_round_trip():
    h = password_hash("right horse battery staple")
    assert verify_password("right horse battery staple", h)


def test_wrong_password_rejected():
    h = password_hash("right horse")
    assert not verify_password("wrong horse", h)


def test_format_is_the_contracted_scrypt_string():
    h = password_hash("pw")
    assert re.fullmatch(r"scrypt\$16384\$8\$1\$[A-Za-z0-9+/]+={0,2}\$[A-Za-z0-9+/]+={0,2}", h), h


def test_salt_is_random_per_hash():
    assert password_hash("same") != password_hash("same")


def test_verifies_an_independently_computed_scrypt_hash():
    # Interop: a hash produced by a plain RFC-7914 scrypt call (the shape the Go agent emits via
    # golang.org/x/crypto/scrypt) must verify here, and a wrong password must not.
    pw = "decoy-pw-7"
    salt = b"0123456789abcdef"  # 16 bytes
    dk = hashlib.scrypt(pw.encode(), salt=salt, n=16384, r=8, p=1, dklen=32)
    enc = "scrypt$16384$8$1$%s$%s" % (base64.b64encode(salt).decode(), base64.b64encode(dk).decode())
    assert verify_password(pw, enc)
    assert not verify_password("decoy-pw-8", enc)


def test_malformed_hash_is_rejected_not_raised():
    # A corrupt or non-scrypt stored record must never crash detection -- it just fails to verify.
    assert not verify_password("pw", "not-a-scrypt-string")
    assert not verify_password("pw", "scrypt$16384$8$1$onlyfivefields")
    assert not verify_password("pw", "bcrypt$16384$8$1$c2FsdA==$ZGs=")


def test_a_hash_with_other_costs_is_refused_without_working_it_out():
    # Whoever enrols a hash chooses its numbers; large ones would hold every sign-in up for a minute.
    costly = password_hash("pw").replace("$8$1$", "$8$1024$")
    began = time.monotonic()
    assert not verify_password("pw", costly)
    assert time.monotonic() - began < 0.02
