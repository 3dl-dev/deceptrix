"""Loopback acceptance for the served decoy system: stand up the REAL system and grade the full HTTP path.

    python3 -m identity.deploy --loopback-acceptance --mode watch|enforce

Generates a config from a throwaway seed, starts the controller + served decoy/real sites (serve.build +
serve.server) on 127.0.0.1:0, drives a real login over HTTP from a loopback client (socket -> Handler ->
site.respond -> signin -> controller), and grades from the controller journal. Exit 0 on PASS, 1 on FAIL.

watch   = the fake-login alarm is recorded in the controller; NO cutoff is enforced or journalled.
enforce = the alarm is recorded AND the laptop+user cutoff is in the controller.
Both    = a real login over HTTP stays silent (no alarm).

Benign isolate: a cut is recorded to the controller only; this NEVER runs iptables on the host (serve.drop
is not used). Loopback only -- nothing leaves the machine. The founder OK'd this socket-binding step
first-hand on 2026-12-29, past Phase 1's in-process line; it is a self-contained acceptance, not a deploy to
any network.
"""
import http.client
import os
import sys
import tempfile
import threading
import time
import urllib.parse
from datetime import datetime, timezone
from pathlib import Path

from .controller import Controller
from .laptop import plan
from .serve import build, server
from .sites import Site

WORDS = ["atlas", "beacon", "harbor", "kestrel", "meridian", "quartz", "summit", "verdant"]


def _throwaway():
    """A fresh config from a random throwaway seed: 2 real logins, 3 fakes, on one laptop."""
    secret = os.urandom(32)
    p = plan(real=2, fake=3, domain="acme.example", user="dana", laptop="LT-ACC",
             words=WORDS, secret=secret, now=datetime(2026, 6, 1, tzinfo=timezone.utc))
    return p.config, secret


def _post_login(port, host, words, secret, user, password):
    """POST credentials to host's login page over the loopback server. Returns the HTTP status. The site is
    reproduced locally (same host+secret) only to learn its login path and field names -- the served site is
    the authority."""
    site = Site(host, words, secret, None)
    user_field, pass_field = site.fields
    body = urllib.parse.urlencode({user_field: user, pass_field: password})
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    try:
        conn.request("POST", site.login_path, body,
                     {"Host": host, "Content-Type": "application/x-www-form-urlencoded",
                      "Content-Length": str(len(body))})
        resp = conn.getresponse()
        resp.read()
        return resp.status
    finally:
        conn.close()


def loopback_acceptance(mode):
    """Run the acceptance for one mode. Returns (ok, checks) where checks is a list of (label, passed)."""
    if mode not in ("watch", "enforce"):
        raise ValueError("mode must be 'watch' or 'enforce'")
    config, secret = _throwaway()
    words = config["words"]
    real = config["real"][0]            # [host, user, password, laptop]
    fake = config["fake"][0]

    with tempfile.TemporaryDirectory() as d:
        controller = Controller(os.path.join(d, "journal.jsonl"))
        controller.enrol([{"id": f"f{i}", "service": r[0], "user": r[1], "laptop": r[3]}
                          for i, r in enumerate(config["fake"])])

        enforced = []                   # laptops the benign isolate was asked to cut -- recorded, never iptables

        if mode == "enforce":
            log_sink = controller.touch
            cut_sink = lambda e: controller.cut(e["target"])
            isolate = enforced.append
        else:                           # watch: alarm recorded, nothing enforced or journalled
            log_sink = controller.touch
            cut_sink = lambda e: None
            isolate = lambda laptop: None

        sites, signin = build(config, log_sink, isolate, cut_log=cut_sink)
        web = server(sites, signin, ("127.0.0.1", 0))
        port = web.server_address[1]
        thread = threading.Thread(target=web.serve_forever, daemon=True)
        thread.start()
        try:
            touches_before = len(controller.touches)
            _post_login(port, real[0], words, secret, real[1], real[2])         # a real login...
            real_silent = len(controller.touches) == touches_before             # ...is silent

            _post_login(port, fake[0], words, secret, fake[1], fake[2])         # a fake login raises the alarm
            deadline = time.time() + 3.0
            while mode == "enforce" and time.time() < deadline and not (
                    controller.is_cut({"laptop": fake[3]}) and controller.is_cut({"user": fake[1]})):
                time.sleep(0.03)
            alarm = any(t.get("kind") == "login" and t.get("service") == fake[0]
                        for t in controller.touches)
            laptop_cut = controller.is_cut({"laptop": fake[3]})
            user_cut = controller.is_cut({"user": fake[1]})
            orders = controller.orders()
        finally:
            web.shutdown()
            web.server_close()

    checks = [
        ("real login over HTTP stays silent (no alarm)", real_silent),
        ("fake login over HTTP raises a login alarm in the controller", alarm),
    ]
    if mode == "enforce":
        checks += [
            ("the laptop is cut in the controller", laptop_cut),
            ("the user is cut in the controller", user_cut),
            ("the cut was enforced through the benign isolate (no iptables)", fake[3] in enforced),
        ]
    else:
        checks += [
            ("no cutoff is journalled (watch is warn-only)", orders == []),
            ("nothing was enforced on the host (watch)", enforced == []),
        ]
    return all(passed for _, passed in checks), checks


def main(argv):
    if "--loopback-acceptance" not in argv:
        print("usage: python3 -m identity.deploy --loopback-acceptance --mode watch|enforce", file=sys.stderr)
        return 2
    mode = argv[argv.index("--mode") + 1] if "--mode" in argv and argv.index("--mode") + 1 < len(argv) else None
    if mode not in ("watch", "enforce"):
        print("--mode must be watch or enforce", file=sys.stderr)
        return 2
    ok, checks = loopback_acceptance(mode)
    for label, passed in checks:
        print(f"[{'PASS' if passed else 'FAIL'}] {label}")
    print(f"{'PASS' if ok else 'FAIL'}: loopback {mode} acceptance")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
