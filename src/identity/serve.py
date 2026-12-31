"""Serves the lab company's sites: python3 -m identity.serve <config.json> <alert log> <address> [cert key]."""
import json
import ssl
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from .files import FileService
from .signin import Login, SignIn
from .sites import Site

TICK = 0.1          # seconds between looks for a cut that is due
LARGEST = 65536     # bytes accepted in a form


def _sink(target):
    """Where an event goes: a callable is used as-is (so serve can feed a live controller), a path gets
    JSON lines appended (the CLI's log files), None drops it. Backward compatible with the path callers."""
    if target is None:
        return lambda event: None
    if callable(target):
        return target

    def write(event):
        with open(target, "a") as out:
            out.write(json.dumps(event) + "\n")
    return write


def build(config, log, isolate, cut_log=None, block=lambda source: None):
    alert = _sink(log)
    record_cut = _sink(cut_log)

    real, fake = ([Login(*x) for x in config[kind]] for kind in ("real", "fake"))
    secret = bytes.fromhex(config["secret"])
    # the install seed goes to SignIn too, so planted fake session cookies are recognised (ride detection)
    signin = SignIn(real, fake, alert, isolate, config["delay"], cut_log=record_cut, secret=secret,
                    block=block, laptop_at={a: laptop for laptop, a in config.get("laptops", {}).items()}.get)
    prize = config.get("file_service") or {}      # one host may hold the file the attack must reach
    real_hosts = {x.service for x in real}
    decoy_laptop = {x.service: x.laptop for x in fake if x.service not in real_hosts}  # a host only in fakes
    sites = {}
    for h in {x.service for x in real + fake}:
        if h == prize.get("host"):
            sites[h] = FileService(h, config["words"], secret, signin, prize["prize"])
        elif h in decoy_laptop:                    # a decoy site: every GET of it is a visit touch
            sites[h] = Site(h, config["words"], secret, signin, on_visit=alert, laptop=decoy_laptop[h])
        else:
            sites[h] = Site(h, config["words"], secret, signin)   # a real company site: silent
    return sites, signin


def server(sites, signin, address):
    lock = threading.Lock()     # sign-in state is shared by every request and the timer

    class Handler(BaseHTTPRequestHandler):
        protocol_version, server_version, sys_version = "HTTP/1.1", "nginx", ""
        timeout = 30

        def version_string(self):
            return self.server_version

        def answer(self):
            site = sites.get(self.headers.get("Host", "").split(":")[0].lower())
            length = self.headers.get("Content-Length", "0")
            if not length.isdigit() or int(length) > LARGEST:
                status, headers, body = 413, {"Connection": "close"}, ""
            else:
                form = self.rfile.read(int(length)).decode(errors="replace")
                if site is None:
                    status, headers, body = 404, {}, ""
                else:
                    with lock:
                        status, headers, body = site.respond(
                            self.command, self.path, {k.lower(): v for k, v in self.headers.items()}, form,
                            self.client_address[0])
            data = body.encode()
            self.send_response(status)
            for name, value in {"Content-Type": "text/html; charset=utf-8", "Content-Length": len(data),
                                **headers}.items():
                self.send_header(name, str(value))
            self.end_headers()
            self.wfile.write(data)

        do_GET = do_POST = answer

        def log_message(self, *args):
            pass

    class Server(ThreadingHTTPServer):
        daemon_threads = True

        def server_close(self):
            self.stopped.set()
            super().server_close()

    web = Server(address, Handler)
    web.stopped = threading.Event()

    def tick():
        while not web.stopped.wait(TICK):
            with lock:
                signin.settle()

    threading.Thread(target=tick, daemon=True).start()
    return web


def block(address):
    """Cuts an address off here. In the lab every site is on this machine."""
    subprocess.run(["iptables", "-I", "INPUT", "-s", address, "-j", "DROP"], check=True)


def drop(addresses):
    """Cuts a laptop off here, by its address."""
    return lambda laptop: block(addresses[laptop])


def main(config, log, address, cert=None, key=None):
    config = json.loads(Path(config).read_text())
    sites, signin = build(config, log, drop(config["laptops"]), block=block)
    web = server(sites, signin, (address, 443 if cert else 80))
    if cert:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(cert, key)
        web.socket = context.wrap_socket(web.socket, server_side=True, do_handshake_on_connect=False)
    web.serve_forever()


if __name__ == "__main__":
    main(*sys.argv[1:])


def reapply_cuts(controller, signin, isolate, block=lambda source: None):
    """On boot, re-apply enforcement for every cut still in force in the controller's journal (applied
    only). The controller is the durable record; this makes a restarted system re-assert the cuts rather
    than merely remember them (CONTRACTS §5-§6; the demo's pull-the-plug test)."""
    for order in controller.orders():
        target = order["target"]
        signin.enforce_cut(target)
        if "laptop" in target:
            isolate(target["laptop"])
        elif "source" in target:
            block(target["source"])
