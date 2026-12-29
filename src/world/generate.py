"""Fake hosts that imitate the hosts of a target. Host i depends only on (seed, i).

A fake takes its shape (OS, services, account count, file and login volume) from one
observed host and draws the details from what was observed anywhere on the target.
"""
import hashlib
import hmac
import posixpath
import re
from datetime import timedelta

from . import model as m
from .seed import stream

# Words an infrastructure host is commonly named after. The target's own words are added.
ROLES = """web db api app mail vpn proxy cache queue build ci git runner backup log metrics
monitor dns dhcp auth ldap files nas media print jump bastion edge gateway worker node
relay broker search store vault registry mirror test stage dev ops admin wiki chat""".split()
QUALIFIERS = """old new int ext lab hq dc east west north south blue green red gold primary
secondary spare tmp pre core pub priv""".split()
WORDS = """notes report backup config deploy install setup readme todo draft export import
sync monitor cleanup rotate restart migrate check status index main server client handler
schema query audit invoice plan minutes inventory""".split()

SYSTEM_ROOTS = {"etc", "var", "usr", "opt"}
PROFILE_FOLDERS = {"Desktop", "Documents", "Downloads", "Pictures", "Music", "Videos",
                   "Favorites", "Links"}

# A decoy must not advertise a service it cannot answer in protocol depth; add a name here
# only once it has a faithful responder (a reversible surface reduction).
SERVICEABLE = frozenset({"sshd", "nginx"})


class Generator:
    def __init__(self, target: m.World, secret: bytes, recorded=()):
        """recorded: services whose first reply was recorded, which decoys can therefore offer too."""
        self.offered = {*SERVICEABLE, *recorded}
        self.secret = secret
        self.organization = target.organization
        self.as_of = target.as_of
        self.shapes = [target.only(int(h.id[1:])) for h in target.hosts]
        self.real_names = {h.hostname.lower() for h in target.hosts}
        # Strip trailing digits from learned tokens: otherwise a token like "db1" becomes a
        # role and also arises as role "db" + suffix "1", a duplicate-hostname contradiction.
        learned = {re.sub(r"\d+$", "", w) for name in self.real_names for w in re.split(r"[-_.]", name)}
        self.roles = sorted({*ROLES, *(w for w in learned if len(w) > 1)})
        self.users = sorted({a.username for a in target.accounts} - {"root"})
        # Folders on more than one host are house conventions and are copied as they are.
        seen = {}
        for f in target.files:
            for folder in f.path.split("/")[2:-1]:
                seen.setdefault(folder, set()).add(f.host_id)
        self.shared_folders = {folder for folder, hosts in seen.items() if len(hosts) > 1}
        # Versions observed per (OS, service), so a fake only ever advertises a version seen
        # on a real host of its own OS -- no Ubuntu host wearing a Debian sshd string.
        host_os = {h.id: h.os for h in target.hosts}
        self.versions = {}
        for s in target.services:
            self.versions.setdefault((host_os[s.host_id], s.name), []).append(s.version)

    def world(self, indices) -> m.World:
        out = m.World(self.organization, self.as_of, [], [], [], [], [], [], [], [])
        for index in indices:
            self._add_host(out, index)
        return out

    def _hostname(self, index):
        """Unique by construction: index -> name is one-to-one for a given seed."""
        r = len(self.roles)
        q = len(QUALIFIERS) + 1
        suffixes = [""] + [f"-{c}" for c in "abcdefgh"] + [str(n) for n in range(1, 10)]
        space = r * q * len(suffixes)
        key = int.from_bytes(hmac.new(self.secret, b"names", hashlib.sha256).digest()[:8], "big")
        step = key % space | 1
        while _gcd(step, space) != 1:
            step += 2
        rounds, slot = divmod(index, space)
        slot = (slot * step + key) % space
        slot, role = divmod(slot, r)
        suffix, qualifier = divmod(slot, q)
        name = self.roles[role]
        if qualifier:
            name = f"{name}-{QUALIFIERS[qualifier - 1]}"
        name += suffixes[suffix]
        if rounds:
            name += f"-{rounds + 1:02d}"
        return name + "-x" if name in self.real_names else name

    def _add_host(self, out, index):
        rng = stream(self.secret, "host", index)
        shape = rng.choice(self.shapes)
        original = shape.hosts[0]
        host = f"h{index}"
        # Real machines are often created in batches, so keep the day and vary the time.
        born = original.created_at + timedelta(seconds=rng.randrange(-20000, 20000))
        born = min(max(born, self.organization.founded_at), self.as_of)
        name = self._hostname(index)
        if original.hostname.isupper():
            name = name.upper()
        out.hosts.append(m.Host(id=host, hostname=name, os=original.os,
                                role="", department="", created_at=born,
                                kernel=original.kernel, kernel_build=original.kernel_build))

        def later(offset):
            jitter = timedelta(seconds=rng.randrange(0, 3600))
            return min(born + max(offset, timedelta(0)) + jitter, self.as_of)

        accounts = {}
        for i, a in enumerate(shape.accounts, 1):
            name = a.username
            if name != "root" and self.users and rng.random() < 0.05:
                name = rng.choice(self.users)
            created = later(a.created_at - original.created_at)
            accounts[a.id] = m.Account(f"{host}-a{i}", name, created, host_id=host)
        out.accounts += accounts.values()

        services = {}
        for i, s in enumerate(shape.services, 1):
            services[s.id] = m.Service(
                f"{host}-s{i}", host, s.name,
                s.version if rng.random() < 0.8 else rng.choice(self.versions[(original.os, s.name)]),
                s.port,
                later(s.installed_at - original.created_at))
        # Every service is drawn (so the rng stream is unchanged) but only serviceable ones
        # are advertised; a dropped service takes its dependent credentials with it.
        out.services += [s for s in services.values() if s.name in self.offered]

        for i, c in enumerate(shape.credentials, 1):
            account, service = accounts[c.account_id], services[c.service_id]
            credential = m.Credential(
                f"{host}-c{i}", account.id, service.id, c.kind,
                max(later(c.created_at - original.created_at),
                    account.created_at, service.installed_at))
            if service.name in self.offered:
                out.credentials.append(credential)

        # One renaming per folder keeps the tree's shape; names change, types do not.
        folders, used = {}, set()
        for i, template in enumerate(shape.files, 1):
            owner = accounts[template.owner_account_id]
            home, inner = _home(template.path, owner.username)
            for depth in range(len(inner)):
                key = tuple(inner[:depth + 1])
                # System software names the first folder under /etc, /var and the like.
                keep = (inner[depth] in self.shared_folders or inner[depth] in PROFILE_FOLDERS
                        or (depth == 0 and template.path.split("/")[1] in SYSTEM_ROOTS))
                folders.setdefault(key, inner[depth] if keep else rng.choice(WORDS))
            directory = "/".join([home] + [folders[tuple(inner[:d + 1])] for d in range(len(inner))])
            extension = posixpath.splitext(template.path)[1]
            name = rng.choice(WORDS)
            if rng.random() < 0.5:
                name += rng.choice("-_") + rng.choice(WORDS)
            path, n = f"{directory}/{name}{extension}", 1
            while path in used:
                n += 1
                path = f"{directory}/{name}-{n}{extension}"
            used.add(path)
            created = max(later(template.created_at - original.created_at), owner.created_at)
            modified = min(created + (template.modified_at - template.created_at), self.as_of)
            out.files.append(m.File(f"{host}-f{i}", host, path, owner.id, created, modified))

        for i, e in enumerate(shape.events, 1):
            account = accounts.get(e.account_id)
            at = later(e.at - original.created_at)
            if account:
                at = max(at, account.created_at)
            out.events.append(m.Event(f"{host}-e{i}", e.kind, at, host,
                                      account.id if account else None))


def _home(path, username):
    """(the owner's home for this kind of path, the folders inside it)."""
    parts = path.split("/")
    if parts[1] == "root":
        return "/root" if username == "root" else f"/home/{username}", parts[2:-1]
    if parts[1] == "home":
        return f"/home/{username}", parts[3:-1]
    if len(parts) > 3 and parts[1].lower() == "users":
        return f"{parts[0]}/{parts[1]}/{username}", parts[3:-1]
    return "/".join(parts[:2]), parts[2:-1]


def _gcd(a, b):
    while b:
        a, b = b, a % b
    return a
