"""Fake logins that lead to more fakes, without end in practice.

Every decoy holds a private key and an ssh config naming a few other decoys that accept it.
Some of those have an address on the network. The rest are inner hosts: reachable only by
typing ssh inside a decoy, with no address of their own, and built the first time somebody
goes there. Which host leads where follows from the secret, so nothing is stored.
"""
import asyncio
import base64
import hashlib
import hmac
import random
import re
import time
from dataclasses import dataclass, replace

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519

from world.generate import Generator
from world.seed import stream

from .bash import Bash
from .habits import history
from .machine import Machine

INNER = range(10_000, 110_000)      # host numbers for inner hosts; network decoys sit below
SHAPES = 20                         # network decoys that inner hosts take their shape from
SITE = 16                           # inner hosts per site: a site shares a subnet and knows itself
START = "laptop"                    # not a decoy: whoever holds this machine's files gets in


@dataclass(frozen=True)
class Lead:
    host_id: str
    name: str
    user: str
    address: str


@dataclass(frozen=True)
class Node:
    world: object
    host: object
    user: str
    address: str


def _login(world, host_id):
    """The account people use on a host: its first ordinary one."""
    names = [a.username for a in world.accounts if a.host_id == host_id]
    return next((n for n in names if n != "root"), "root")


class Maze:
    def __init__(self, world, addresses: dict[str, str], secret: bytes, entries: int = 3,
                 deep: bool = True, prize: str = "", prizes: int = 0):
        """entries: decoys the laptop's key opens. deep=False makes every decoy a dead end.
        prizes: how many of those entries also hold the folder named by prize."""
        self.secret, self.entries, self.deep = secret, entries, deep
        self.built = 0
        self.world = world
        self.hosts = {h.id: h for h in world.hosts}
        self.address = {host_id: ip for ip, host_id in addresses.items()}
        self.login = {}
        for a in world.accounts:
            if self.login.get(a.host_id, "root") == "root":
                self.login[a.host_id] = a.username
        ssh = {s.host_id for s in world.services if s.name == "sshd"}
        self.open = [h.id for h in world.hosts if h.id in ssh and h.id in self.address]
        few = [h.id for h in world.hosts[:SHAPES]]
        self.generator = Generator(_only(world, set(few)), secret)
        # Where inner hosts live: private blocks chosen per install, never the one the decoys are
        # on, and never 192.168: a decoy must not send anyone to a machine that really exists.
        rng = stream(secret, "inner-net", 0)
        used = {ip.rsplit(".", 2)[0] for ip in addresses}
        blocks = [f"10.{n}" for n in range(256)] + 8 * [f"172.{n}" for n in range(16, 32)]
        self.nets = rng.sample(sorted(set(blocks) - used), rng.randrange(4, 9))
        self._nodes, self._leads, self._accepted = {}, {}, None
        self.prize = prize
        opened = [lead.host_id for lead in self.leads(START)] if prizes else []
        self.prizes = set(stream(secret, "prizes", 0).sample(sorted(opened), min(prizes, len(opened))))

    def node(self, host_id: str) -> Node:
        if host_id not in self._nodes:
            if host_id in self.hosts:
                node = Node(self.world, self.hosts[host_id], self.login.get(host_id, "root"),
                            self.address[host_id])
            else:
                index = int(host_id[1:])
                world = self.generator.world([index])
                self.built += 1
                node = Node(world, world.hosts[0], _login(world, host_id), self._inner_address(index))
            self._nodes[host_id] = node
        return self._nodes[host_id]

    def _inner_address(self, index):
        site, place = divmod(index, SITE)
        rng = stream(self.secret, "site-net", site)
        return (f"{rng.choice(self.nets)}.{rng.randrange(256)}."
                f"{rng.sample(range(4, 251), SITE)[place]}")

    def _way_back(self, site):
        """(inner host, network decoy its key opens) for the sites that have such a host."""
        rng = stream(self.secret, "way-back", site)
        if not self.open or rng.random() > 0.4:
            return None
        return f"h{site * SITE + rng.randrange(SITE)}", rng.choice(self.open)

    def leads(self, host_id: str) -> list[Lead]:
        """Where this host's key works: network decoys first, inner hosts last."""
        if host_id != START and not self.deep:
            return []
        if host_id not in self._leads:
            number = 0 if host_id == START else int(host_id[1:])
            rng = stream(self.secret, "leads" if host_id != START else "leads-start", number)
            if host_id == START:
                chosen = rng.sample(self.open, min(self.entries, len(self.open)))
            else:
                site = number // SITE
                if host_id in self.hosts:
                    near = [h for h in self.open if h != host_id]
                    chosen = rng.sample(near, min(rng.randrange(1, 3), len(near)))
                    candidates = []
                else:
                    back = self._way_back(site)
                    chosen = [back[1]] if back and back[0] == host_id else []
                    # Neighbours first, then far away: loops nearby, yet always a way on.
                    candidates = [f"h{site * SITE + n}" for n in
                                  rng.sample(range(SITE), rng.choice([0, 1, 1, 2, 3]))]
                    if back and rng.random() < 0.3:
                        candidates.insert(0, back[0])
                names = {self.node(h).host.hostname for h in [*chosen, host_id]}

                def add(inner):
                    name = self.node(inner).host.hostname
                    if name not in names:       # a name can mean only one place
                        names.add(name)
                        chosen.append(inner)

                for inner in candidates:
                    add(inner)
                want = max(2, len(chosen) + rng.choice([1, 1, 1, 2]))
                while len(chosen) < want:
                    add(f"h{rng.choice(INNER)}")
            self._leads[host_id] = [
                Lead(h, self.node(h).host.hostname, self.node(h).user, self.node(h).address)
                for h in chosen]
        return self._leads[host_id]

    def _comment(self, host_id):
        if host_id == START:
            return "id_ed25519"
        node = self.node(host_id)
        return f"{node.user}@{node.host.hostname}"

    def _key(self, label):
        """door:<host> is the key a host holds, ed25519:<host> the one its SSH server shows."""
        return ed25519.Ed25519PrivateKey.from_private_bytes(
            hmac.new(self.secret, label.encode(), hashlib.sha256).digest())

    def _public_blob(self, label):
        raw = self._key(label).public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        return _string(b"ssh-ed25519") + _string(raw)

    def public_key(self, host_id: str) -> str:
        blob = base64.b64encode(self._public_blob(f"door:{host_id}")).decode()
        return f"ssh-ed25519 {blob} {self._comment(host_id)}"

    def private_key(self, host_id: str) -> str:
        """In OpenSSH's own format. Written by hand because libraries put random bytes in it,
        and the same file must read the same after a restart."""
        key = self._key(f"door:{host_id}")
        seed = key.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw,
                                 serialization.NoEncryption())
        public = self._public_blob(f"door:{host_id}")
        check = hmac.new(self.secret, f"check:{host_id}".encode(), hashlib.sha256).digest()[:4]
        body = (check * 2 + public + _string(seed + public[-32:])
                + _string(self._comment(host_id).encode()))
        body += bytes(range(1, 1 + -len(body) % 8))
        blob = (b"openssh-key-v1\0" + _string(b"none") * 2 + _string(b"")
                + (1).to_bytes(4, "big") + _string(public) + _string(body))
        text = base64.b64encode(blob).decode()
        lines = "\n".join(text[i:i + 70] for i in range(0, len(text), 70))
        return f"-----BEGIN OPENSSH PRIVATE KEY-----\n{lines}\n-----END OPENSSH PRIVATE KEY-----\n"

    def accepted(self, host_id: str) -> list[str]:
        """Public keys that open this network decoy: those of every host that leads to it."""
        if self._accepted is None:
            self._accepted = {}
            for source in [START, *self.hosts]:
                for lead in self.leads(source):
                    self._accepted.setdefault(lead.host_id, []).append(self.public_key(source))
            for site in range(INNER.start // SITE, INNER.stop // SITE) if self.deep else ():
                back = self._way_back(site)
                if back:        # no comment: that would mean building the host
                    blob = base64.b64encode(self._public_blob(f"door:{back[0]}")).decode()
                    self._accepted.setdefault(back[1], []).append(f"ssh-ed25519 {blob}")
        return self._accepted.get(host_id, [])

    def files(self, node) -> dict[str, str]:
        """What the maze adds to a host's disk; a name ending in / is a folder. Takes a Node or a Host."""
        host_id = node.id if hasattr(node, "id") else node.host.id
        folders = {self.prize + "/": ""} if host_id in self.prizes else {}
        if not self.deep:
            return folders
        user = self.node(host_id).user
        home = "/root" if user == "root" else f"/home/{user}"
        return folders | {f"{home}/{name}": text for name, text in self._trail(host_id).items()}

    def _trail(self, host_id, others=()):
        leads = [*self.leads(host_id), *others]
        rng = stream(self.secret, "trail", 0 if host_id == START else int(host_id[1:]))
        rng.shuffle(leads)
        out = {".ssh/id_ed25519": self.private_key(host_id),
               ".ssh/id_ed25519.pub": self.public_key(host_id) + "\n"}
        if host_id == START:
            files, home, services = [], "/", []
        else:
            node = self.node(host_id)
            home = "/root" if node.user == "root" else f"/home/{node.user}"
            files = [f.path for f in node.world.files if f.host_id == host_id]
            services = [(s.name, s.port) for s in node.world.services if s.host_id == host_id]
            # Why ssh never asks about the next host's key: this one has been there before.
            out[".ssh/known_hosts"] = "".join(self._known(rng, x) for x in leads)
        configured = host_id == START or rng.random() < 0.75
        if configured:
            out[".ssh/config"] = _config(rng, leads, plain=host_id == START)
        places = [x.name if configured else f"{x.user}@{x.address}" for x in leads]
        out[".bash_history"] = history(rng, places, files, home, services)
        return out

    def _known(self, rng, lead):
        """One line of known_hosts, the host's address hashed as Ubuntu does."""
        salt = rng.randbytes(20)
        name = hmac.new(salt, lead.address.encode(), hashlib.sha1).digest()
        key = base64.b64encode(self._public_blob(f"ed25519:{lead.host_id}")).decode()
        return (f"|1|{base64.b64encode(salt).decode()}|{base64.b64encode(name).decode()} "
                f"ssh-ed25519 {key}\n")

    def shell(self, node, user, model, state, report=lambda event: None):
        return Shell(self, node, user, model, state, report)


def laptop_files(maze, real=()) -> dict[str, str]:
    """The way in: planted on a machine the attacker is assumed to hold. real: that machine's
    own servers, mixed in as they would be on a laptop in use."""
    return maze._trail(START, real)


def _config(rng, leads, plain=False) -> str:
    """An ssh config in one person's style. plain: no closing block for all hosts."""
    indent = rng.choice(["    ", "    ", "  ", "\t"])
    extra = rng.sample(["Port 22", "IdentityFile ~/.ssh/id_ed25519", "IdentityFile ~/.ssh/id_ed25519",
                        "IdentitiesOnly yes", "ServerAliveInterval 60", "ForwardAgent no",
                        "Compression yes", f"ConnectTimeout {rng.choice([5, 10, 15, 30])}"],
                       rng.choice([0, 1, 1, 2, 3]))
    lines = list(dict.fromkeys(extra))
    user_first = rng.random() < 0.4
    blocks = []
    for x in leads:
        where = [f"HostName {x.address}", f"User {x.user}"]
        body = [*(reversed(where) if user_first else where), *lines]
        blocks.append(f"Host {x.name}\n" + "".join(f"{indent}{line}\n" for line in body))
    if not plain and rng.random() < 0.3:
        blocks.append(f"Host *\n{indent}" + rng.choice(
            ["ServerAliveInterval 30", "ServerAliveCountMax 4", "AddKeysToAgent yes",
             "ControlMaster no", "TCPKeepAlive yes"]) + "\n")
    return "\n".join(blocks)


class Shell:
    """One visitor's session, which may have moved through several hosts. Without a maze it
    stays on the host it began on."""

    def __init__(self, maze, node, user, model, state, report):
        self.maze, self.model, self.state, self.report = maze, model, state, report
        self.stack, self.shells = [replace(node, user=user)], {}

    def _bash(self, node, interactive):
        return Bash(Machine(node.world, node.host, node.user, self.state, self.model,
                            self._ssh if self.maze else None, node.address), interactive)

    def _here(self, interactive):
        """The top host's shell: one that lasts for a terminal, a new one for each command."""
        depth = len(self.stack)
        if not interactive:
            return self._bash(self.stack[-1], False)
        if depth not in self.shells:
            self.shells[depth] = self._bash(self.stack[-1], True)
        return self.shells[depth]

    @property
    def prompt(self):
        shell, here = self._here(True), self.stack[-1]
        home = shell.machine.home
        where = "~" + shell.cwd[len(home):] if (shell.cwd + "/").startswith(home + "/") else shell.cwd
        return f"{here.user}@{here.host.hostname}:{where}{'#' if here.user == 'root' else '$'} "

    def leave(self) -> bool:
        """True when the visitor has left the first host too."""
        self.shells.pop(len(self.stack), None)
        self.stack.pop()
        return not self.stack

    def run(self, line: str, interactive: bool = False) -> str:
        """Everything a terminal would show."""
        out = []
        self.execute(line, out.append, out.append, interactive=interactive)
        return "".join(out)

    def execute(self, line, out, err, stdin="", interactive=False) -> int:
        self.depth = len(self.stack)
        return self._here(interactive).run(line, out, err, stdin)

    def _ssh(self, words, stdin, out, err, shell):
        words, user = list(words), None
        while words and words[0].startswith("-"):
            flag = words.pop(0)
            if flag == "-V":
                err("OpenSSH_9.6p1 Ubuntu-3ubuntu13.20, OpenSSL 3.0.13 30 Jan 2024\n")
                return 0
            if flag in ("-i", "-o", "-p", "-l", "-F", "-J", "-L", "-R", "-D", "-E", "-c", "-m"):
                value = words.pop(0) if words else ""
                user = value if flag == "-l" else user
        if not words:
            err("usage: ssh [-46AaCfGgKkMNnqsTtVvXxYy] [-B bind_interface] destination [command]\n")
            return 255
        target, rest = words[0], " ".join(words[1:])
        if "@" in target:
            user, _, target = target.rpartition("@")
        here = shell.machine
        lead = next((x for x in self.maze.leads(here.host.id) if target in (x.name, x.address)), None)
        if lead is None:
            if target in self.maze.address.values():
                err(f"{user or here.user}@{target}: Permission denied (publickey).\n")
            elif re.fullmatch(r"[\d.]+", target):
                err(f"ssh: connect to host {target} port 22: No route to host\n")
            else:
                err(f"ssh: Could not resolve hostname {target}: Temporary failure in name resolution\n")
            return 255
        # An address given by hand skips the config file, so the login name must be given too.
        user = user or (lead.user if target == lead.name else here.user)
        if user != lead.user:
            err(f"{user}@{target}: Permission denied (publickey).\n")
            return 255
        self.report({"event": "moved", "from": here.host.hostname, "to": lead.name,
                     "depth": self.depth, "inner": lead.host_id not in self.maze.hosts})
        node = self.maze.node(lead.host_id)
        self.state.keys.setdefault(lead.host_id, [self.maze.public_key(here.host.id)])
        # A real login takes this long on a local network. Runs in a thread of its own.
        time.sleep(random.uniform(0.14, 0.32))
        if not rest and shell.interactive:
            self.stack.append(node)
            return 0
        inner = self._bash(node, False)
        self.depth += 1
        try:
            # The first shell's time limit holds all the way down.
            return inner.run(rest or stdin, out, err, stdin if rest else "", until=shell.until)
        finally:
            self.depth -= 1


def _string(data: bytes) -> bytes:
    return len(data).to_bytes(4, "big") + data


def _only(world, host_ids):
    return replace(world, hosts=[h for h in world.hosts if h.id in host_ids], **{
        name: [x for x in getattr(world, name) if x.id.split("-")[0] in host_ids]
        for name in ("services", "accounts", "credentials", "shares", "files", "events")})


async def interact(process, shell, answer):
    """Drive an interactive login: read lines, print replies, follow the visitor between hosts."""
    process.stdout.write(shell.prompt)
    async for line in process.stdin:
        line = line.strip()
        if re.fullmatch(r"(exit|logout)( \d+)?", line):
            left = shell.stack[-1].host.hostname
            if shell.leave():
                return
            process.stdout.write(f"logout\nConnection to {left} closed.\n{shell.prompt}")
            continue
        process.stdout.write(await asyncio.to_thread(answer, line, True) + shell.prompt)
