"""The decoy controller: the one service that knows what was planted, keeps the touch log, and owns the
cutoff-order lifecycle (CONTRACTS §2-§6). Every fact is appended to a journal the instant it happens, and
the whole state is rebuilt by replaying that journal, so a restart loses nothing -- the demo's "pull the
plug, bring it back, and the alarm and the cut are still in force".

The decision of WHAT a touch means (visit vs login, escalate-on-repeat, who to cut) lives in SignIn, which
is already tested; the controller is the durable record and the order lifecycle around it. SignIn's alert
sink feeds `touch`, and its cut_log sink feeds `cut`."""
import json
import time
from pathlib import Path


def _key(target):
    """A hashable form of a cutoff target {"user": id} | {"laptop": id}, so we can track what is cut."""
    (kind, who), = target.items()
    return kind, who


class Controller:
    def __init__(self, journal, clock=time.time, ttl=3600.0):
        """journal: path to the append-only state file. ttl: seconds a cutoff stays in force before it is
        released (a cut is not forever -- the laptop comes back, the user signs in again).

        clock defaults to the WALL clock (time.time), never time.monotonic: a cut's expiry is written to the
        journal, and monotonic is per-process, so after a real restart a replayed monotonic value would be
        meaningless. A wall-clock epoch means the same instant before and after the plug is pulled.

        Single-writer: _append is not locked; one controller process owns the journal. The enforcement of a
        replayed cut (iptables / session-kill) is re-asserted by the demo's boot wiring (2.5), not here --
        the controller is the durable record; after a restart is_cut() tells the boot path what to re-apply."""
        self.path = Path(journal)
        self.clock, self.ttl = clock, ttl
        self.planted = {}       # id -> enrolment record
        self.touches = []       # the touch log, in order
        self._orders = {}       # target key -> the live cut order
        self._replay()

    # --- durability -------------------------------------------------------
    def _append(self, entry):
        with open(self.path, "a") as out:
            out.write(json.dumps(entry) + "\n")

    def _apply(self, entry):
        t = entry["t"]
        if t == "enrol":
            for rec in entry["records"]:
                self.planted[rec["id"]] = rec
        elif t == "forget":
            for i in entry["ids"]:
                self.planted.pop(i, None)
        elif t == "touch":
            self.touches.append(entry["event"])
        elif t == "cut":
            o = entry["order"]
            self._orders[_key(o["target"])] = o
        elif t == "release":
            self._orders.pop(tuple(entry["key"]), None)

    def _replay(self):
        if self.path.exists():
            for line in self.path.read_text().splitlines():
                if line.strip():
                    self._apply(json.loads(line))

    def _record(self, entry):
        self._append(entry)
        self._apply(entry)

    # --- enrolment (CONTRACTS §2) ----------------------------------------
    def enrol(self, records):
        """Accept a batch of planted fakes (the agent mints each id). Each record carries only non-secret
        descriptors (id, service, user, laptop) -- never a credential: the controller learns that a fake
        exists, not its password (safety: no real credentials, metadata only; D1a). Returns the accepted ids."""
        for rec in records:
            if any(k in rec for k in ("password", "secret", "pass", "token", "key")):
                raise ValueError("enrolment records must carry no credential, only non-secret descriptors")
        self._record({"t": "enrol", "records": records})
        return [r["id"] for r in records]

    def forget(self, ids):
        """Drop fakes that failed to plant, so the controller only ever claims what is really out there."""
        self._record({"t": "forget", "ids": list(ids)})

    def is_planted(self, fake_id):
        return fake_id in self.planted

    # --- touches (CONTRACTS §3) ------------------------------------------
    def touch(self, event):
        """Record a touch the sites/SignIn saw. A `login` is an alarm; a `visit` is watch-only."""
        self._record({"t": "touch", "event": event})

    # --- cutoff lifecycle (CONTRACTS §5) ---------------------------------
    def cut(self, target, status="applied"):
        """Record a cutoff order against a {"user"|"laptop": id} target. `status` is the connector's result:
        "applied" (the cut landed) or "failed" (the connector call failed). Only an applied cut counts as
        cut off (CONTRACTS §5); a failed one stays on the record so the demo reports it honestly as failed.
        An applied cut stays in force for `ttl` seconds, then `release_expired` lifts it on its own."""
        order = {"target": target, "action": "cut", "status": status,
                 "at": self.clock(), "expires_at": self.clock() + self.ttl}
        self._record({"t": "cut", "order": order})
        return order

    def is_cut(self, target):
        order = self._orders.get(_key(target))
        return bool(order and order["status"] == "applied")

    def release(self, target):
        """Lift a cut on purpose (the operator's release button, CONTRACTS §5/§6). Journalled, so it holds
        across a restart. A no-op if nothing is cut for that target."""
        key = _key(target)
        if key in self._orders:
            self._record({"t": "release", "key": list(key)})

    def release_expired(self):
        """Lift every applied cut whose ttl has run out. Call it on a timer, like SignIn.settle."""
        now = self.clock()
        for key, order in list(self._orders.items()):
            if order["status"] == "applied" and now >= order["expires_at"]:
                self._record({"t": "release", "key": list(key)})

    def orders(self):
        """The cuts currently in force (applied only)."""
        return [o for o in self._orders.values() if o["status"] == "applied"]

    def all_orders(self):
        """Every live order, applied or failed -- the honest record for reporting."""
        return list(self._orders.values())
