"""entity = f(secret_seed, kind, index): a keyed, stable random stream per entity."""
import hashlib
import hmac
import random


def stream(secret: bytes, kind: str, index: int) -> random.Random:
    digest = hmac.new(secret, f"{kind}:{index}".encode(), hashlib.sha256).digest()
    return random.Random(int.from_bytes(digest, "big"))
