"""One alert per intruder, not per decoy, repeated only while the intruder is still not blocked. Approved scanners are ignored.

Every touch can still be recorded: it is evidence, and later training data.
"""
import time
from datetime import datetime, timezone

QUIET_SECONDS = 3600
RETRY_SECONDS = 10          # a block takes about 2; whoever still touches decoys after this was not blocked

HOLD_SECONDS = 3            # a new intruder waits this long to log in to a decoy, while the block lands


class Alarm:
    def __init__(self, send, approved: set[str], record=None, clock=time.monotonic):
        self.send = send
        self.record = record
        self.approved = approved
        self.clock = clock
        self.alerted = {}           # who -> [when last alerted, how often again]

    def _raise(self, who, event):
        """Send unless this intruder's last alert is still taking effect."""
        now, seen = self.clock(), self.alerted.get(who)
        if seen is None or now - seen[0] > QUIET_SECONDS:
            self.alerted[who] = [now, 0]
        elif now - seen[0] > RETRY_SECONDS:
            seen[:] = now, seen[1] + 1
            event = event | {"again": seen[1]}
        else:
            return
        self.send(event)

    def touch(self, source, host_id, hostname, port):
        if source in self.approved:
            return
        event = {"at": datetime.now(timezone.utc).isoformat(), "source": source,
                 "decoy": hostname, "port": port, "kind": "touch"}
        if self.record:
            self.record(event)
        self._raise(source, event)

    def hold(self, source) -> float:
        """Seconds this visitor should still wait. Without it, a script that goes down a list of
        hosts is on the next one, perhaps a real one, before the block has landed."""
        seen = self.alerted.get(source)
        return max(0, seen[0] + HOLD_SECONDS - self.clock()) if seen else 0

    def login(self, source, hostname, user):
        """Somebody opened a decoy with a key we planted. There is no innocent way to do that,
        so earlier touches do not silence it and approved scanners are not excused."""
        self._raise((source, "login"), {"at": datetime.now(timezone.utc).isoformat(), "source": source,
                                        "decoy": hostname, "user": user, "kind": "login"})
