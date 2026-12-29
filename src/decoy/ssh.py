"""An SSH server per decoy: its own banner and host keys, key login only, like the real ones."""
import asyncio
import hashlib
import hmac

import asyncssh
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519

from .gateway import ssh_version
from .maze import Node, Shell, interact
from .state import DecoyState

# What OpenSSH 9.6 on Ubuntu 24.04 offers, in its order, as far as this library can.
ALGORITHMS = {
    "kex_algs": ["sntrup761x25519-sha512@openssh.com", "curve25519-sha256",
                 "curve25519-sha256@libssh.org", "ecdh-sha2-nistp256", "ecdh-sha2-nistp384",
                 "ecdh-sha2-nistp521", "diffie-hellman-group-exchange-sha256",
                 "diffie-hellman-group16-sha512", "diffie-hellman-group18-sha512",
                 "diffie-hellman-group14-sha256"],
    "encryption_algs": ["chacha20-poly1305@openssh.com", "aes128-ctr", "aes192-ctr",
                        "aes256-ctr", "aes128-gcm@openssh.com", "aes256-gcm@openssh.com"],
    "mac_algs": ["umac-64-etm@openssh.com", "umac-128-etm@openssh.com",
                 "hmac-sha2-256-etm@openssh.com", "hmac-sha2-512-etm@openssh.com",
                 "hmac-sha1-etm@openssh.com", "umac-64@openssh.com", "umac-128@openssh.com",
                 "hmac-sha2-256", "hmac-sha2-512", "hmac-sha1"],
    "compression_algs": ["none", "zlib@openssh.com"],
    # Without this the library also offers RSA names that OpenSSH dropped.
    "signature_algs": ["rsa-sha2-512", "rsa-sha2-256", "ecdsa-sha2-nistp256", "ssh-ed25519"],
}


def _supported():
    available = {
        "kex_algs": asyncssh.kex.get_kex_algs(),
        "encryption_algs": asyncssh.encryption.get_encryption_algs(),
        "mac_algs": asyncssh.mac.get_mac_algs(),
        "compression_algs": asyncssh.compression.get_compression_algs(),
        "signature_algs": asyncssh.public_key.get_public_key_algs(),
    }
    return {name: [a for a in wanted if a.encode() in available[name]]
            for name, wanted in ALGORITHMS.items()}


def host_keys(secret: bytes, host_id: str):
    def material(kind):
        return hmac.new(secret, f"{kind}:{host_id}".encode(), hashlib.sha256).digest()

    keys = [ed25519.Ed25519PrivateKey.from_private_bytes(material("ed25519")),
            ec.derive_private_key(int.from_bytes(material("ecdsa"), "big") >> 1, ec.SECP256R1())]
    return [asyncssh.import_private_key(k.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption())) for k in keys]


def _rsa(pem):
    """An RSA host key that offers only the signature types current OpenSSH does."""
    # We made this key, so skip the check that takes 0.1 s: with thousands of decoys that is
    # minutes in which the last of them do not answer.
    key = asyncssh.import_private_key(pem, unsafe_skip_rsa_key_validation=True)
    key.sig_algorithms = (b"rsa-sha2-512", b"rsa-sha2-256")
    return key


class _Server(asyncssh.SSHServer):
    def __init__(self, planted, report, hold=None):
        self.planted, self.report, self.hold = planted, report, hold

    def connection_made(self, connection):
        self.source = connection.get_extra_info("peername")[0]
        self.report({"event": "connect", "source": self.source})

    async def begin_auth(self, username):
        self.user = username
        if self.hold:
            await asyncio.sleep(self.hold(self.source))
        return True

    def auth_completed(self):
        self.report({"event": "login", "source": self.source, "user": self.user})

    def public_key_auth_supported(self):
        return True

    def validate_public_key(self, username, key):
        fingerprint = key.get_fingerprint()
        self.report({"event": "key-offered", "source": self.source, "user": username,
                     "key": fingerprint})
        return fingerprint in self.planted


async def listen(world, host, address, port, secret, planted: list[str], report, model_factory,
                 extra_keys: list[str] = (), state=None, maze=None, hold=None):
    """planted: public keys left on laptops; only those get in.

    model_factory, if given, is called once per connection so that each attacker's session
    gets its own conversation history, never another attacker's. state, if given, is the
    gateway-wide memory (files written, answers cached) shared across every session.
    maze, if given, lets a visitor go on to other decoys from this one.
    hold, if given, says how many seconds a visitor must wait before logging in.
    """
    service = next(s for s in world.services if s.host_id == host.id and s.name == "sshd")
    fingerprints = {asyncssh.import_public_key(k).get_fingerprint() for k in planted}

    state = state or DecoyState(world, key=secret)
    state.keys[host.id] = list(planted)

    async def session(process):
        user = process.get_extra_info("username")
        source = process.get_extra_info("peername")[0]
        model = model_factory() if model_factory else None

        def step(command, interactive=False):
            report({"event": "command", "source": source, "user": user, "command": command})
            try:
                return shell.run(command, interactive)
            except Exception as fault:
                report({"event": "fault", "command": command, "error": repr(fault)[:300]})
                return ""

        def execute(command, stdin):
            report({"event": "command", "source": source, "user": user, "command": command})
            out, err = [], []
            try:
                status = shell.execute(command, out.append, err.append, stdin)
            except Exception as fault:
                report({"event": "fault", "command": command, "error": repr(fault)[:300]})
                status = 1
            return "".join(out), "".join(err), status

        node = maze.node(host.id) if maze else Node(world, host, user, address)
        shell = Shell(maze, node, user, model, state,
                      lambda event: report(event | {"source": source}))
        status = 0
        # The work runs in a thread: a model call or a sleep must not stop the other decoys.
        try:
            if process.command is not None:
                try:        # what is piped in, if anything; an idle connection sends nothing
                    stdin = await asyncio.wait_for(process.stdin.read(), 0.3)
                except asyncio.TimeoutError:
                    stdin = ""
                out, err, status = await asyncio.to_thread(execute, process.command, stdin)
            elif process.term_type is None:
                out, err, status = await asyncio.to_thread(execute, await process.stdin.read(), "")
            else:
                await interact(process, shell, step)
                out = err = ""
            process.stdout.write(out)
            process.stderr.write(err)
        except (asyncssh.BreakReceived, asyncssh.TerminalSizeChanged, ConnectionError):
            pass
        process.exit(status)

    return await asyncssh.listen(
        address, port, server_factory=lambda: _Server(fingerprints, report, hold),
        server_host_keys=[_rsa(k) for k in extra_keys] + host_keys(secret, host.id)[::-1],
        process_factory=session,
        server_version=ssh_version(service.version), reuse_address=True, **_supported())
