"""entity = f(secret_seed, kind, index): a keyed, stable random stream per entity.

CLI: `python3 -m world.seed --new` prints a fresh per-install secret seed (hex). Safety comes from this
seed, not from the code being secret, so it is minted on the receiver and never carried, logged, or shared.
"""
import hashlib
import hmac
import random
import secrets


def stream(secret: bytes, kind: str, index: int) -> random.Random:
    digest = hmac.new(secret, f"{kind}:{index}".encode(), hashlib.sha256).digest()
    return random.Random(int.from_bytes(digest, "big"))


def new_seed(nbytes: int = 32) -> bytes:
    """A fresh per-install secret seed from the OS CSPRNG."""
    return secrets.token_bytes(nbytes)


def _main(argv=None):
    import argparse
    import sys
    ap = argparse.ArgumentParser(prog="world.seed", description="Mint a per-install secret seed.")
    ap.add_argument("--new", action="store_true", help="print a fresh seed as hex and exit")
    args = ap.parse_args(argv)
    if args.new:
        sys.stdout.write(new_seed().hex() + "\n")
        return 0
    ap.error("nothing to do (try --new)")


if __name__ == "__main__":
    raise SystemExit(_main())
