"""The decoy controller: the one service that knows what was planted, keeps the touch log, and owns the
cutoff-order lifecycle (CONTRACTS §2-§6). Every fact is appended to a journal the instant it happens, and
the whole state is rebuilt by replaying that journal, so a restart loses nothing -- the demo's "pull the
plug, bring it back, and the alarm and the cut are still in force".

The decision of WHAT a touch means (visit vs login, escalate-on-repeat, who to cut) lives in SignIn, which
is already tested; the controller is the durable record and the order lifecycle around it. SignIn's alert
sink feeds `touch`, and its cut_log sink feeds `cut`."""
import hashlib
import json
import secrets
import time
from pathlib import Path


def _key(target):
    """A hashable form of a cutoff target {"user": id} | {"laptop": id} | {"source": address}, so we can track what is cut."""
    (kind, who), = target.items()
    return kind, who


def _digest(token):
    """How a one-time code or identity is kept. They are long and random, so a plain hash is enough."""
    return hashlib.sha256(token.encode()).hexdigest()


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
        self.handles = {}       # id -> native store handle (opaque string), reported after planting
        self.touches = []       # the touch log, in order
        self._orders = {}       # target key -> the live cut order
        self._to_refresh = set()    # ids the agent should re-plant (CONTRACTS §2 lifecycle)
        self._to_remove = set()     # ids the agent should un-plant
        self._codes = {}        # digest of an unused one-time code -> {laptop, expires_at}
        self._identities = {}   # digest of an identity -> the laptop it belongs to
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
                self.handles.pop(i, None)
                self._to_remove.discard(i)      # forgetting a removed fake is the ack that clears its order
                self._to_refresh.discard(i)
        elif t == "handles":
            self.handles.update(entry["mapping"])
            for i in entry["mapping"]:
                self._to_refresh.discard(i)     # a fresh handle is the ack that a refresh is done
        elif t == "mark":
            (self._to_refresh if entry["kind"] == "refresh" else self._to_remove).update(entry["ids"])
        elif t == "invite":
            self._codes[entry["code"]] = {"laptop": entry["laptop"], "expires_at": entry["expires_at"]}
        elif t == "join":
            self._codes.pop(entry["code"], None)
            self._identities = {k: v for k, v in self._identities.items() if v != entry["laptop"]}
            self._identities[entry["identity"]] = entry["laptop"]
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

    # --- which laptop is calling (CONTRACTS §2) --------------------------
    def invite(self, laptop, lasts=86400.0):
        """A one-time code for the operator to give this laptop. Only its digest is kept."""
        code = secrets.token_urlsafe(24)
        self._record({"t": "invite", "code": _digest(code), "laptop": laptop, "expires_at": self.clock() + lasts})
        return code

    def join(self, code):
        """Trade a one-time code for the laptop's identity: (laptop, identity), or None if the code is wrong,
        used or late. The laptop's earlier identity, if any, stops working."""
        found = self._codes.get(_digest(code))
        if found is None or self.clock() >= found["expires_at"]:
            return None
        identity = secrets.token_urlsafe(32)
        self._record({"t": "join", "code": _digest(code), "laptop": found["laptop"], "identity": _digest(identity)})
        return found["laptop"], identity

    def laptop_of(self, identity):
        """The laptop this identity belongs to, or None."""
        return self._identities.get(_digest(identity)) if identity else None

    def owns(self, laptop, ids):
        return all(i in self.planted and self.planted[i].get("laptop") == laptop for i in ids)

    def forgettable(self, fake_id):
        """Forgetting a fake switches its alarm off, so a laptop may ask only when the fake was never reported
        planted (the plant failed) or when we ordered it out."""
        return fake_id not in self.handles or fake_id in self._to_remove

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

    def record_handles(self, mapping):
        """Record the native store handle (CONTRACTS §1/§2) the agent reports after planting, keyed by the
        id the agent minted. The handle is opaque to the controller (a cookie/password rowid as a decimal
        string, a Credential Manager target name, ...); the agent interprets it per store on remove/check.
        Journalled, so it survives a restart. Lets a later survey subtract our fakes as `ours`."""
        self._record({"t": "handles", "mapping": {str(k): str(v) for k, v in mapping.items()}})

    def handle_of(self, fake_id):
        return self.handles.get(fake_id)

    # --- planted-fake lifecycle (CONTRACTS §2: the controller sends the ids) ----
    def schedule_refresh(self, ids):
        """Mark planted fakes for the agent to RE-PLANT (e.g. a cookie near expiry). The agent reads this in
        /orders, re-enrols + re-plants, and reports the fresh handle; that handle clears the order. Journalled."""
        self._record({"t": "mark", "kind": "refresh", "ids": [str(i) for i in ids]})

    def schedule_remove(self, ids):
        """Mark planted fakes for the agent to UN-PLANT (the operator rotates one out). The agent reads this in
        /orders, removes the native row, and forgets the id; the forget clears the order. Journalled."""
        self._record({"t": "mark", "kind": "remove", "ids": [str(i) for i in ids]})

    def agent_orders(self, laptop):
        """What this laptop's agent should do to its planted fakes (CONTRACTS §2):
        `{refresh:[{id, store, handle, record}], remove:[{id, store, handle}]}`.

        refresh is a DATE-PATCH in place (extend the live window), not a re-plant: the agent patches the row
        at `handle` for its `store`, keeping the encrypted value -- so it needs no retained token/plaintext,
        honouring "the agent keeps nothing". The dates themselves are plant-local (the agent invents fresh
        ones, as at planting; /enrol omits timestamps, so the controller never held them). The agent acks by
        re-reporting the id via /planted (same handle); remove is acked by /forget. `store` and `handle` say
        which row/columns to touch; `handle` is None if never reported."""
        def entry(i, with_record):
            rec = self.planted[i]
            e = {"id": i, "store": rec.get("store"), "handle": self.handles.get(i)}
            if with_record:
                e["record"] = rec
            return e
        return {"refresh": [entry(i, True) for i in sorted(self._to_refresh) if self.owns(laptop, [i])],
                "remove": [entry(i, False) for i in sorted(self._to_remove) if self.owns(laptop, [i])]}

    # --- touches (CONTRACTS §3) ------------------------------------------
    def touch(self, event):
        """Record a touch the sites/SignIn saw. A `login` is an alarm; a `visit` is watch-only."""
        self._record({"t": "touch", "event": event})

    # --- cutoff lifecycle (CONTRACTS §5) ---------------------------------
    def cut(self, target, status="applied"):
        """Record a cutoff order against a {"user"|"laptop"|"source": id} target. `status` is the connector's result:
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
