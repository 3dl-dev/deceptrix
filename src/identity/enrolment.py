"""The enrolment endpoint of the decoy controller (CONTRACTS §2 transport). The laptop agent POSTs the
fakes it planted; the controller records them and returns, for each cookie fake, the seed-derived session
token the agent plants as the decoy tag -- the one secret the controller hands back, whose only power is to
trip the alarm. JSON over the wire; the install secret never leaves the controller, only the per-fake token
derived from it.

A laptop joins once, with a one-time code from the operator, and gets its identity. Every other call must carry
it (Authorization: Bearer <identity>). The laptop is taken from the identity, never from a message, and a laptop
can see and change only its own fakes.

Endpoints (all JSON, over TLS):
  POST /join     {code} -> {laptop, identity}; 403 if the code is wrong, used or late
  POST /enrol    {user, fakes:[{id, store, service, user[, password_hash]}...]}
                 -> {accepted: true, ids:[...], cookies:{id:{name, token}}, tokens:{id: token},
                     logins:{id:{origin_url, signon_realm, username_element, password_element}}}
                    cookies: per cookie fake, the seed-derived NAME the site reads + the decoy TOKEN; tokens:
                    the flat token-only alias kept one release. logins: per password fake, the assembled
                    saved-login form the agent plants (origin from the serve layer, path+fields seed-derived;
                    no token -- the agent keeps the plaintext, the site verifies the enrolled scrypt hash).
  POST /planted  {user, handles:{id: native_handle(string)}}         -> {ok: true}
  POST /forget   {ids:[...]}                                                 -> {ok: true}
  GET  /orders   -> {refresh:[{id, store, handle, record}], remove:[{id, store, handle}]}
                 what the agent should do to its planted fakes; refresh is a date-patch in place (keep the
                 encrypted value), remove deletes the row. It acks via /planted (re-report the id) or
                 /forget, so there is no separate ack endpoint.

Refusals: 401 no valid identity; 403 not the caller's fake, or a fake that may not be forgotten; 409 an id or a
login that is already held; 400 a message that is not as above. A refused message changes nothing.
"""
import json
import re
import ssl
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from .signin import HASH, fake_session_token
from .sites import cookie_name, login_form

LARGEST = 1 << 20   # a plant batch is small; cap the body like the site server does


HOST = re.compile(r"(?=.{1,253}$)[a-z0-9]([a-z0-9_-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9_-]*[a-z0-9])?)*")
STORES = {"passwords", "cookies", "credential_manager"}
WIRE = {"id", "store", "service", "user", "password_hash", "laptop"}    # laptop: older agents send it; ignored


def _default_origin(service):
    # product sites are served over TLS on the default port; the serve layer overrides this with the exact
    # origin (scheme, port) when it stands a site up, e.g. plain http on the sealed lab subnet.
    return f"https://{service}"


def _cookies_for(records, secret):
    # Only cookie fakes carry anything back: the seed-derived session TOKEN (the decoy tag, exactly what
    # SignIn recomputes on login, so riding it trips the alarm) AND the seed-derived NAME the decoy site
    # reads -- the agent plants under that name rather than guessing, so a wrong guess can't no-op the ride.
    # Password / Credential-Manager fakes are minted with their own random password and enrolled hash-only.
    return {r["id"]: {"name": cookie_name(r["service"], secret),
                      "token": fake_session_token(secret, r["service"], r["user"])}
            for r in records if r.get("store") == "cookies"}


def _logins_for(records, secret, origin_of):
    # A password fake carries back the assembled saved-login form the agent plants (origin from the serve
    # layer, path + fields seed-derived). No token: the agent mints and keeps the plaintext; the site
    # verifies a submitted password against the enrolled scrypt hash.
    return {r["id"]: login_form(r["service"], secret, origin_of(r["service"]))
            for r in records if r.get("store") == "passwords"}


class Refused(Exception):
    def __init__(self, status, why):
        self.status, self.why = status, why


def _strings(items):
    """items, if they are a list of non-empty strings."""
    if not isinstance(items, list) or not all(isinstance(i, str) and i for i in items):
        raise Refused(400, "malformed request body")
    return items


def _records(controller, laptop, fakes):
    """What /enrol may record: well-formed descriptors, for this laptop, that take over nobody's fake."""
    if not isinstance(fakes, list) or not all(isinstance(f, dict) for f in fakes):
        raise Refused(400, "malformed request body")
    records = []
    for f in fakes:
        if f.keys() - WIRE:
            raise Refused(400, "records must carry only non-secret descriptors")
        _strings([f.get(k) for k in ("id", "service", "user", "store")])
        if f["store"] not in STORES:
            raise Refused(400, "no such store")
        service = f["service"].lower()          # as the browser will ask for it
        if not HOST.fullmatch(service):
            raise Refused(400, "service must be a host name")
        hashed = f.get("password_hash")
        if (hashed is not None) if f["store"] == "cookies" else not HASH.fullmatch(str(hashed)):
            raise Refused(400, "a password fake needs a hash in the agreed form, and a cookie fake has none")
        records.append({**f, "service": service, "laptop": laptop})
    ids = [r["id"] for r in records]
    if len(set(ids)) < len(ids) or any(controller.is_planted(i) for i in ids):
        raise Refused(409, "that id is already held")
    # A site knows a fake only by service and user, so one held by two laptops would name the wrong one.
    elsewhere = {(p["service"], p["user"]) for p in controller.planted.values() if p.get("laptop") != laptop}
    # And a login has one entry per store, so nobody can pile up passwords that each sign-in must work through.
    entries = [(p["service"], p["user"], p.get("store")) for p in controller.planted.values()]
    entries += [(r["service"], r["user"], r["store"]) for r in records]
    if any((r["service"], r["user"]) in elsewhere for r in records) or len(set(entries)) < len(entries):
        raise Refused(409, "that login is already held")
    return records


def dispatch(controller, secret, method, path, body, origin_of=None, identity=None):
    """Pure request handler (no socket): returns (status:int, response:dict). `body` is the parsed JSON
    object, or None. `identity` is what the caller presented. `origin_of(service)` gives a decoy site's exact
    serving origin for the login form; it defaults to the product https convention. The HTTP shell is a thin
    wrapper over this, so the §2 contract is unit-testable."""
    try:
        return 200, _answer(controller, secret, method, path, body if isinstance(body, dict) else {},
                            origin_of or _default_origin, identity)
    except Refused as refused:
        reply = {"error": refused.why}
        return refused.status, {"accepted": False, **reply} if path == "/enrol" else reply


def _answer(controller, secret, method, path, body, origin_of, identity):
    call = method, path
    if call == ("POST", "/join"):
        joined = controller.join(*_strings([body.get("code")]))
        if joined is None:
            raise Refused(403, "that code is not valid")
        return dict(zip(("laptop", "identity"), joined))
    laptop = controller.laptop_of(identity)
    if laptop is None:
        raise Refused(401, "no valid identity")
    if call == ("POST", "/enrol"):
        records = _records(controller, laptop, body.get("fakes"))
        ids = controller.enrol(records)
        cookies = _cookies_for(records, secret)
        tokens = {i: c["token"] for i, c in cookies.items()}   # deprecated flat alias, one release
        return {"accepted": True, "ids": ids, "cookies": cookies, "tokens": tokens,
                "logins": _logins_for(records, secret, origin_of)}
    if call == ("POST", "/planted"):
        handles = body.get("handles")
        if not isinstance(handles, dict):
            raise Refused(400, "malformed request body")
        _strings(list(handles.values()))
        if not controller.owns(laptop, handles):
            raise Refused(403, "not your fake")
        controller.record_handles(handles)
        return {"ok": True}
    if call == ("POST", "/forget"):
        ids = _strings(body.get("ids"))
        if not controller.owns(laptop, ids):
            raise Refused(403, "not your fake")
        if not all(controller.forgettable(i) for i in ids):
            raise Refused(403, "a planted fake is forgotten only after an order to remove it")
        controller.forget(ids)
        return {"ok": True}
    if call == ("GET", "/orders"):
        return controller.agent_orders(laptop)
    raise Refused(404, "no such endpoint")


def server(controller, secret, address, cert, key, origin_of=None):
    """A JSON HTTPS shell over dispatch(). One lock guards the controller (its journal append + replay are
    not thread-safe). `origin_of(service)` is passed through to the login form (serve layer supplies the
    exact origin; defaults to https). Returns a ThreadingHTTPServer; the caller runs serve_forever()."""
    lock = threading.Lock()

    class Handler(BaseHTTPRequestHandler):
        protocol_version, server_version, sys_version = "HTTP/1.1", "nginx", ""
        timeout = 30

        def version_string(self):
            return self.server_version

        def answer(self):
            scheme, _, identity = self.headers.get("Authorization", "").partition(" ")
            length = self.headers.get("Content-Length", "0")
            if not length.isdigit() or int(length) > LARGEST:
                status, payload = 413, {"error": "too large"}
            else:
                raw = self.rfile.read(int(length)) if int(length) else b""
                try:
                    body = json.loads(raw) if raw else None
                except json.JSONDecodeError:
                    status, payload = 400, {"error": "body is not JSON"}
                else:
                    with lock:
                        status, payload = dispatch(controller, secret, self.command, self.path, body,
                                                   origin_of, identity if scheme == "Bearer" else None)
            data = json.dumps(payload).encode()
            self.send_response(status)
            for name, value in {"Content-Type": "application/json", "Content-Length": len(data)}.items():
                self.send_header(name, str(value))
            self.end_headers()
            self.wfile.write(data)

        do_GET = do_POST = answer

        def log_message(self, *args):
            pass

    web = ThreadingHTTPServer(address, Handler)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert, key)
    web.socket = context.wrap_socket(web.socket, server_side=True, do_handshake_on_connect=False)
    return web
