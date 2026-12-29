"""Plays back the first reply a real service gave, as if this decoy had given it.

What a visitor sends is compared with the recorded openings and otherwise ignored: nothing in it is
interpreted, so there is nothing in it to exploit. After one reply the conversation is over.
"""
import re
import struct

EPOCH = 11644473600          # seconds from 1601, where Windows counts from, to 1970
LOOK = 64                    # bytes of an opening that are compared


def _filetime(at):
    return int((at + EPOCH) * 10**7)


class Replay:
    def __init__(self, recording):
        self.name, self.at = recording["name"], recording["at"]
        self.replies = [(bytes.fromhex(p), bytes.fromhex(r)) for p, r in recording["replies"]]

    def greeting(self, hostname, now) -> bytes:
        return next((self._own(r, hostname, now) for p, r in self.replies if not p), b"")

    def answer(self, opening: bytes, hostname, now) -> bytes:
        def alike(probe):
            return sum(a == b for a, b in zip(probe[:LOOK], opening))
        probe, reply = max(((p, r) for p, r in self.replies if p), key=lambda x: alike(x[0]), default=(b"", b""))
        return self._own(reply, hostname, now) if probe and alike(probe) else b""

    def _own(self, reply, hostname, now):
        """The recorded machine's name and clock replaced by this decoy's."""
        for old, new in ((self.name, hostname), (self.name.upper(), hostname.upper())):
            wide = old.encode("utf-16le")
            reply = reply.replace(wide, new.encode("utf-16le"))
            # A name in a padded field keeps the field's width; in running text it does not.
            reply = re.sub(re.escape(old.encode()) + rb"(\0*)", lambda m: self._fit(m, new.encode()), reply)
        for i in range(len(reply) - 7):
            if abs(struct.unpack_from("<Q", reply, i)[0] - _filetime(self.at)) < 86400 * 10**7:
                reply = reply[:i] + struct.pack("<Q", _filetime(now)) + reply[i + 8:]
        return reply

    @staticmethod
    def _fit(found, new):
        width = len(found[0])
        return new[:width - 1].ljust(width, b"\0") if found[1] else new
