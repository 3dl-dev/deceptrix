"""A decoy's imaginary machine: its disk, its accounts and the commands found on it.

The disk is the standard Ubuntu layout (names, sizes and dates seen on a stock server, no
contents), the world's files for this host, and whatever visitors wrote.
"""
import hashlib
import hmac
import re
import shlex
import time
from dataclasses import dataclass, replace
from datetime import datetime, timedelta, timezone
from functools import lru_cache
from pathlib import Path

from . import system
from .bash import Bash, IsDirectory, _escapes, _number
from .recon import Recon

SYSTEM_USERS = """root:x:0:0:root:/root:/bin/bash
daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin
bin:x:2:2:bin:/bin:/usr/sbin/nologin
sys:x:3:3:sys:/dev:/usr/sbin/nologin
sync:x:4:65534:sync:/bin:/bin/sync
games:x:5:60:games:/usr/games:/usr/sbin/nologin
man:x:6:12:man:/var/cache/man:/usr/sbin/nologin
lp:x:7:7:lp:/var/spool/lpd:/usr/sbin/nologin
mail:x:8:8:mail:/var/mail:/usr/sbin/nologin
news:x:9:9:news:/var/spool/news:/usr/sbin/nologin
uucp:x:10:10:uucp:/var/spool/uucp:/usr/sbin/nologin
proxy:x:13:13:proxy:/bin:/usr/sbin/nologin
www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin
backup:x:34:34:backup:/var/backups:/usr/sbin/nologin
list:x:38:38:Mailing List Manager:/var/list:/usr/sbin/nologin
irc:x:39:39:ircd:/run/ircd:/usr/sbin/nologin
_apt:x:42:65534::/nonexistent:/usr/sbin/nologin
nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin
systemd-network:x:998:998:systemd Network Management:/:/usr/sbin/nologin
systemd-timesync:x:996:996:systemd Time Synchronization:/:/usr/sbin/nologin
dhcpcd:x:100:65534:DHCP Client Daemon,,,:/usr/lib/dhcpcd:/bin/false
messagebus:x:101:101::/nonexistent:/usr/sbin/nologin
syslog:x:102:102::/nonexistent:/usr/sbin/nologin
systemd-resolve:x:991:991:systemd Resolver:/:/usr/sbin/nologin
uuidd:x:103:103::/run/uuidd:/usr/sbin/nologin
tss:x:104:104:TPM software stack,,,:/var/lib/tpm:/bin/false
sshd:x:105:65534::/run/sshd:/usr/sbin/nologin
pollinate:x:106:1::/var/cache/pollinate:/bin/false
tcpdump:x:107:108::/nonexistent:/usr/sbin/nologin
landscape:x:108:109::/var/lib/landscape:/usr/sbin/nologin
fwupd-refresh:x:990:990:Firmware update daemon:/var/lib/fwupd:/usr/sbin/nologin
polkitd:x:989:989:User for polkitd:/:/usr/sbin/nologin
"""
HOSTS = """# Your system has configured 'manage_etc_hosts' as True.
# As a result, if you wish for changes to this file to persist
# then you will need to either
# a.) make changes to the master file in /etc/cloud/templates/hosts.debian.tmpl
# b.) change or remove the value of 'manage_etc_hosts' in
#     /etc/cloud/cloud.cfg or cloud-config from user-data
#
127.0.1.1 {name} {name}
127.0.0.1 localhost

# The following lines are desirable for IPv6 capable hosts
::1 localhost ip6-localhost ip6-loopback
ff02::1 ip6-allnodes
ff02::2 ip6-allrouters
"""
PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/usr/games:/usr/local/games:/snap/bin"
VERSIONS = {"python3": "Python 3.12.3\n", "perl": "", "bash": "GNU bash, version 5.2.21(1)-release (x86_64-pc-linux-gnu)\n",
            "git": "git version 2.43.0\n", "openssl": "OpenSSL 3.0.13 30 Jan 2024 (Library: OpenSSL 3.0.13 30 Jan 2024)\n"}


@dataclass(frozen=True)
class Entry:
    kind: str          # d, - or l
    mode: int
    links: int
    owner: str
    group: str
    size: int
    when: datetime
    target: str = ""

    @property
    def text(self):
        bits = "".join(c if self.mode >> (8 - n) & 1 else "-" for n, c in enumerate("rwxrwxrwx"))
        for special, at, letter in ((0o4000, 2, "s"), (0o2000, 5, "s"), (0o1000, 8, "t")):
            if self.mode & special:
                bits = bits[:at] + (letter if bits[at] == "x" else letter.upper()) + bits[at + 1:]
        return self.kind + bits


def _mode(text):
    mode = sum(1 << (8 - n) for n, c in enumerate(text[1:]) if c not in "-ST")
    return mode | (0o4000 if text[3] in "sS" else 0) | (0o2000 if text[6] in "sS" else 0) | (
        0o1000 if text[9] in "tT" else 0)


@lru_cache(1)
def _base():
    """{path: (Entry, was it made when the machine was installed)} and {folder: names}."""
    entries, folders = {}, {}
    for line in (Path(__file__).parent / "data/ubuntu-24.04.txt").read_text().splitlines():
        text, links, owner, group, size, when, path, target = line.split("|")
        fresh = when == "install"
        when = datetime.now(timezone.utc) if fresh else datetime.fromisoformat(when + "+00:00")
        entries[path] = (Entry(text[0], _mode(text), int(links), owner, group, int(size), when, target), fresh)
        folder, _, name = path.rpartition("/")
        folders.setdefault(folder or "/", set()).add(name)
    return entries, folders


class Machine(Recon):
    def __init__(self, world, host, user, state, model=None, ssh=None, address=""):
        """ssh, if given, is called for the ssh command: (words, stdin, out, err, shell) -> status."""
        self.world, self.host, self.user, self.state, self.model, self.ssh = world, host, user, state, model, ssh
        self.address = address or f"10.{int(host.id[1:]) >> 8 & 255}.{int(host.id[1:]) & 255}.4"
        self.people = [a.username for a in world.accounts if a.host_id == host.id and a.username != "root"]
        self.home = self.home_of(user) or f"/home/{user}"
        self.fs = state.filesystem(host, world)
        self.files = {f.path: f for f in world.files if f.host_id == host.id}
        keys, first = state.keys.get(host.id), self.people[0] if self.people else "root"
        path = f"{self.home_of(first)}/.ssh/authorized_keys"
        if keys and path not in self.fs.deleted:     # the key that opened the door is on the door
            self.fs.writes.setdefault(path, "".join(k + "\n" for k in keys))
        self.pid = 1000 + self.number("pid", 60000) + int(time.time()) % 5000

    def number(self, label, limit):
        digest = hmac.new(self.state.key, f"{label}:{self.host.id}".encode(), hashlib.sha256).digest()
        return int.from_bytes(digest[:6], "big") % limit

    def environment(self, interactive):
        out = {"HOME": self.home, "USER": self.user, "LOGNAME": self.user, "SHELL": "/bin/bash",
               "PATH": PATH, "LANG": "C.UTF-8", "HOSTNAME": self.host.hostname, "SHLVL": "1", "IFS": " \t\n",
               "MOTD_SHOWN": "pam", "XDG_SESSION_TYPE": "tty", "XDG_RUNTIME_DIR": f"/run/user/{self.uid(self.user)}",
               "BASH_VERSION": "5.2.21(1)-release", "UID": str(self.uid(self.user)), "EUID": str(self.uid(self.user)),
               "HOSTTYPE": "x86_64", "OSTYPE": "linux-gnu", "MACHTYPE": "x86_64-pc-linux-gnu"}
        return out | ({"TERM": "xterm-256color"} if interactive else {})

    def uid(self, name):
        return system._uid(self.world, self.host, name)

    def home_of(self, name):
        return "/root" if name == "root" else f"/home/{name}" if name in self.people else ""

    # --- disk ---

    def _made(self, path):
        """What was put here by the world or a visitor, as an Entry, or None."""
        owner = next((p for p in self.people if path.startswith(f"/home/{p}/") or path == f"/home/{p}"),
                     "root" if not path.startswith(("/tmp/", "/var/tmp/")) else self.people[0] if self.people else "root")
        inside = path.rstrip("/") + "/"
        text, file = self.fs.read(path), self.files.get(path)
        private = "/.ssh" in path
        if text is not None or (file and path not in self.fs.deleted):
            size = len(text.encode()) if text is not None else 200 + self._spread(path, 9000)
            when = self.fs.times.get(path) or (file.modified_at if file else self._dated(path))
            name = path.rsplit("/", 1)[1]
            mode = 0o600 if name == ".bash_history" or (private and not name.endswith(".pub")) else (
                0o644 if private or owner == "root" else 0o664)
            return Entry("-", mode, 1, owner, owner, size, when)
        below = [p for p in self._all() if p.startswith(inside)]
        if path in self.fs.dirs or below:
            times = [self.files[p].modified_at for p in below if p in self.files]
            subfolders = {p[len(inside):].split("/")[0] for p in below if "/" in p[len(inside):]}
            when = self.fs.times.get(path) or max(times, default=self._dated(path))
            return Entry("d", 0o700 if private else 0o755 if owner == "root" else 0o775, 2 + len(subfolders),
                         owner, owner, 4096, when)
        return None

    def _all(self):
        fs = self.fs
        return [p for p in {*self.files, *fs.writes, *fs.dirs} if p not in fs.deleted]

    def _spread(self, path, limit):
        return int.from_bytes(hmac.new(self.state.key, f"{self.host.id}{path}".encode(),
                                       hashlib.sha256).digest()[:4], "big") % limit

    def _dated(self, path):
        """Any moment in the host's life so far. Dates bunched near its start gave fakes away."""
        life = max(timedelta(0), self.world.as_of - self.host.created_at)
        return self.host.created_at + life * (self._spread(path, 10 ** 9) / 10 ** 9)

    def _skeleton(self, path):
        """The dotfiles every account starts with."""
        folder, _, name = path.rpartition("/")
        size = {".bash_logout": 220, ".bashrc": 3771, ".profile": 807}.get(name)
        owner = next((p for p in [*self.people, "root"] if self.home_of(p) == folder), None)
        if not size or not owner:
            return None
        size = {".bashrc": 3106, ".profile": 161}.get(name) if owner == "root" else size
        when = datetime(2024, 4, 22, 13, 4, tzinfo=timezone.utc) if owner == "root" else \
            datetime(2024, 3, 31, 8, 41, tzinfo=timezone.utc)
        return size and Entry("-", 0o644, 1, owner, owner, size, when)

    def resolve(self, path):
        """The path with links followed."""
        for _ in range(8):
            for end in range(1, path.count("/") + 1):
                front = "/".join(path.split("/")[:end + 1])
                entry = _base()[0].get(front)
                if entry and entry[0].kind == "l" and front not in self.fs.deleted:
                    target = entry[0].target
                    target = target if target.startswith("/") else front.rsplit("/", 1)[0] + "/" + target
                    parts = []
                    for part in (target + path[len(front):]).split("/"):
                        parts = parts[:-1] if part == ".." else parts + [part] if part not in ("", ".") else parts
                    path = "/" + "/".join(parts)
                    break
            else:
                return path
        return path

    def stat(self, path, follow=True):
        folder, _, name = path.rpartition("/")
        path = self.resolve(path) if follow else (self.resolve(folder) if folder else "") + "/" + name
        if path == "/":
            return Entry("d", 0o755, 22, "root", "root", 4096, self.host.created_at)
        if path in self.fs.deleted:
            return None
        if text := self.fixed(path):
            base = _base()[0].get(path)
            when = self.host.created_at if not base or base[1] else base[0].when
            return Entry("-", 0o644, 1, "root", "root", len(text.encode()), when)
        people = {f"/home/{p}": p for p in self.people}
        if path in people or path == "/root":
            owner = people.get(path, "root")
            made = self._made(path)
            return Entry("d", 0o700 if owner == "root" else 0o750, made.links if made else 2, owner, owner, 4096,
                         made.when if made else self.host.created_at)
        if found := self._made(path):
            base = _base()[0].get(path)
            return base[0] if base and found.kind == "d" and not base[1] else (
                replace(base[0], when=found.when) if base else found)
        if path == "/home":
            return Entry("d", 0o755, 2 + len(self.people), "root", "root", 4096, self.host.created_at)
        if path in ("/srv", "/opt", "/mnt", "/media"):
            return Entry("d", 0o755, 2, "root", "root", 4096, _base()[0]["/mnt"][0].when)
        if entry := _base()[0].get(path):
            return replace(entry[0], when=self.host.created_at) if entry[1] else entry[0]
        if path in ("/proc/self/root", "/proc/1", "/proc/self"):
            return Entry("d", 0o555, 9, "root", "root", 0, self.host.created_at)
        if path in ("/dev/null", "/dev/zero", "/dev/tty", "/dev/random", "/dev/urandom"):
            return Entry("c", 0o666, 1, "root", "root", 0, self.host.created_at)
        return self._skeleton(path)

    def names(self, path):
        path = self.resolve(path)
        names = set(_base()[1].get(path, ()))
        prefix = path.rstrip("/") + "/"
        names |= {p[len(prefix):].split("/")[0] for p in self._all() if p.startswith(prefix) and p != prefix}
        if path == "/home":
            names |= set(self.people)
        if path == "/":
            names |= {"home", "srv", "opt", "root", "tmp", "proc", "sys", "dev", "run"}
        names |= {n for n in (".bash_logout", ".bashrc", ".profile") if self._skeleton(prefix + n)}
        return sorted(n for n in names if n and prefix + n not in self.fs.deleted)

    def allowed(self, path, want):
        """r, w or x for this user."""
        path = self.resolve(path)
        parts = path.split("/")
        for n in range(1, len(parts)):
            above = self.stat("/".join(parts[:n]) or "/")
            if above and self.user != "root" and not self._bit(above, "x"):
                return False
        entry = self.stat(path)
        if not entry:
            return False
        if self.user == "root":
            return want != "x" or entry.kind == "d" or bool(entry.mode & 0o111)
        return self._bit(entry, want)

    def _bit(self, entry, want):
        groups = {self.user} | ({"adm", "cdrom", "sudo", "dip", "lxd"} if self.uid(self.user) == 1000 else set())
        shift = 6 if entry.owner == self.user else 3 if entry.group in groups else 0
        return bool(entry.mode >> shift & {"r": 4, "w": 2, "x": 1}[want])

    def check(self, op, path):
        entry = self.stat(path, follow=op not in "Lh")
        if not entry:
            return False
        if op in "rwx":
            return self.allowed(path, op)
        return {"e": True, "a": True, "d": entry.kind == "d", "f": entry.kind == "-", "L": entry.kind == "l",
                "h": entry.kind == "l", "s": entry.size > 0, "c": entry.kind == "c",
                "O": entry.owner == self.user, "G": entry.group == self.user,
                "u": bool(entry.mode & 0o4000), "g": bool(entry.mode & 0o2000), "k": bool(entry.mode & 0o1000),
                }.get(op, False)

    def fixed(self, path):
        """Files whose text follows from the host itself."""
        if path in self.fs.writes:
            return None
        if path == "/etc/passwd":
            return SYSTEM_USERS + "".join(f"{p}:x:{self.uid(p)}:{self.uid(p)}:{'Ubuntu' if n == 0 else ''}:/home/{p}:/bin/bash\n"
                                          for n, p in enumerate(self.people))
        if path == "/etc/hostname":
            return self.host.hostname + "\n"
        if path == "/etc/hosts":
            return HOSTS.format(name=self.host.hostname)
        if path in ("/etc/os-release", "/usr/lib/os-release"):
            return system.os_release(self.host)
        if path == "/etc/lsb-release":
            return system.lsb_release(self.host)
        if path == "/etc/resolv.conf":
            return "nameserver 127.0.0.53\noptions edns0 trust-ad\nsearch .\n"
        if path == "/proc/version":
            words = system.uname(self.host, ["-a"]).split()
            return (f"Linux version {words[2]} (buildd@lcy02-amd64-014) (x86_64-linux-gnu-gcc-13 (Ubuntu 13.3.0-6ubuntu2~24.04.1) "
                    f"13.3.0, GNU ld (GNU Binutils for Ubuntu) 2.42) {system.uname(self.host, ['-v']).strip()}\n")
        if path == "/etc/issue":
            return f"Ubuntu {self.host.os.split('-')[-1]} LTS \\n \\l\n\n"
        return None

    def read(self, path):
        """(text, problem)."""
        real = self.resolve(path)
        entry = self.stat(real)
        if not entry:
            return "", "No such file or directory"
        if entry.kind == "d":
            return "", "Is a directory"
        if not self.allowed(real, "r"):
            return "", "Permission denied"
        text = self.fs.read(real)
        if text is None:
            text = self.fixed(real)
        if text is None and self.model and real in self.files:
            text = self.ask(f"cat {shlex.quote(real)}")
        return text or "", ""

    def write(self, path, text, append):
        """Returns the problem, or an empty string."""
        path = self.resolve(path)
        entry, folder = self.stat(path), path.rsplit("/", 1)[0] or "/"
        if entry and entry.kind == "d":
            return "Is a directory"
        above = self.stat(folder)
        if not above:
            return "No such file or directory"
        if above.kind != "d":
            return "Not a directory"
        if entry and entry.kind == "c":
            return ""
        if not self.allowed(path if entry else folder, "w"):
            return "Permission denied"
        if append and entry and self.fs.read(path) is None:
            text = (self.fixed(path) or "") + text
        self.fs.write(path, text, append)
        self.fs.times[path] = datetime.now(timezone.utc)
        return ""

    def glob(self, pattern, shell):
        import fnmatch
        parts, found = shell.path(pattern).split("/")[1:], [""]
        for part in parts:
            magic = re.search(r"[*?\[]", part)
            found = [f"{base}/{name}" for base in found[:500] for name in (
                [n for n in self.names(base or "/") if fnmatch.fnmatchcase(n, part)
                 and (part.startswith(".") or not n.startswith("."))]
                if magic else [part] if self.stat(f"{base}/{part}") else [])]
        if not pattern.startswith("/"):
            cut = shell.cwd.rstrip("/") + "/"
            found = [f[len(cut):] if f.startswith(cut) else f for f in found]
        return sorted(found)

    # --- commands ---

    def which(self, name):
        for folder in ("/usr/sbin", "/usr/bin"):
            if f"{folder}/{name}" in _base()[0]:
                return f"{folder}/{name}"
        return "/usr/bin/ssh" if name == "ssh" else ""

    def ask(self, command):
        """The model's answer, remembered."""
        from .shell import facts
        key = (self.host.id, command)
        if key not in self.state.cache:
            self.state.cache[key] = self.model(facts(self.world, self.host, self.user), command)
        return self.state.cache[key]

    def execute(self, words, stdin, out, err, shell, typed=""):
        name = words[0]
        typed = typed or name
        if typed != name:
            plain = err
            err = lambda text: plain(re.sub(rf"^{re.escape(name)}: ", f"{typed}: ", text, flags=re.M))
        if name == "ssh" and self.ssh:
            return self.ssh(words[1:], stdin, out, err, shell)
        if words[1:] == ["--version"] and name in VERSIONS:
            out(VERSIONS[name])
            return 0
        if name == "[":
            return self._builtin(words, stdin, out, err, shell)
        if method := getattr(self, "c_" + name.replace("-", "_").replace(".", "_"), None):
            return method(words, stdin, out, err, shell)
        if self.model:
            answer = self.ask(" ".join(w if re.fullmatch(r"[-\w./:@%+=,]+", w) else shlex.quote(w) for w in words))
            missing = "command not found" in answer
            (err if missing else out)(answer)
            return 127 if missing else 0
        return 1        # there, but we have nothing true to say

    def _plain(self, words, letters=""):
        """(set of short flags, the rest). letters: flags that take a value, returned as a dict."""
        flags, values, rest, words = set(), {}, [], list(words[1:])
        while words:
            word = words.pop(0)
            if word == "--":
                rest += words
                break
            if word.startswith("--"):
                flags.add(word)
            elif word.startswith("-") and len(word) > 1:
                for n, c in enumerate(word[1:], 1):
                    if c in letters:
                        values[c] = word[n + 1:] or (words.pop(0) if words else "")
                        break
                    flags.add(c)
            else:
                rest.append(word)
        return flags, values, rest

    def c_ls(self, words, stdin, out, err, shell):
        flags, _, names = self._plain(words)
        status, files, folders = 0, [], []
        long = "l" in flags or "n" in flags or "o" in flags
        for name in names or ["."]:
            path = shell.path(name)
            entry = self.stat(path, follow=not long or name.endswith("/"))
            if not entry:
                reachable = self.stat(path.rsplit("/", 1)[0] or "/")
                blocked = reachable and not self.allowed(path.rsplit("/", 1)[0] or "/", "x")
                err(f"ls: cannot access '{name}': {'Permission denied' if blocked else 'No such file or directory'}\n")
                status = 2
            elif entry.kind == "d" and "d" not in flags:
                folders.append((name, path))
            else:
                files.append((name, path, entry))
        order = (lambda e: -e[2].when.timestamp()) if "t" in flags else (lambda e: -e[2].size) if "S" in flags \
            else (lambda e: e[0])

        def show(rows):
            rows = sorted(rows, key=order, reverse="r" in flags)
            if not long:
                if rows:
                    apart = "\n" if "1" in flags or not shell.interactive else "  "
                    out(apart.join(n + ("/" if e.kind == "d" and flags & {"p", "F"} else "") for n, _, e in rows) + "\n")
                return
            table = []
            for name, path, e in rows:
                size = system._human1024(-(-e.size // 1024)) if "h" in flags and e.size >= 1024 else str(e.size)
                who = [str(self.uid(e.owner)), str(self.uid(e.group))] if "n" in flags else [e.owner, e.group]
                recent = timedelta(0) <= datetime.now(timezone.utc) - e.when < timedelta(days=182)
                when = f"{e.when:%b} {e.when.day:2d} " + (f"{e.when:%H:%M}" if recent else f" {e.when.year}")
                table.append([e.text, str(e.links), *who, size, when, name + (f" -> {e.target}" if e.kind == "l" else "")])
            width = [max((len(r[n]) for r in table), default=0) for n in range(6)]
            for r in table:
                out(f"{r[0]} {r[1]:>{width[1]}} {r[2]:<{width[2]}} {r[3]:<{width[3]}} {r[4]:>{width[4]}} {r[5]} {r[6]}\n")

        show(files)
        many = len(folders) + len(files) > 1 or status or "R" in flags
        pending = sorted(folders)
        while pending:
            name, path = pending.pop(0)
            if files or status or out is None:
                pass
            if not self.allowed(path, "r"):
                err(f"ls: cannot open directory '{name}': Permission denied\n")
                status = 2
                continue
            if many and (len(names) > 1 or "R" in flags):
                if files or name != sorted(folders)[0][0]:
                    out("\n")
                out(f"{name}:\n")
            inside = [n for n in self.names(path) if not n.startswith(".") or flags & {"a", "A"}]
            rows = [(n, f"{path.rstrip('/')}/{n}", self.stat(f"{path.rstrip('/')}/{n}", follow=False)) for n in inside]
            rows = [r for r in rows if r[2]]
            if long:
                out(f"total {sum(-(-r[2].size // 4096) * 4 for r in rows if r[2].kind != 'l' and r[1] not in ('/dev', '/run')) + (8 if 'a' in flags else 0)}\n")
            if "a" in flags:
                rows += [(".", path, self.stat(path)), ("..", "", self.stat(path.rsplit("/", 1)[0] or "/"))]
            show(rows)
            if "R" in flags:
                pending = [(f"{name.rstrip('/')}/{n}", p) for n, p, e in rows if e.kind == "d" and n not in (".", "..")] + pending
        return status

    def c_dir(self, words, *io):
        return self.c_ls(["ls", *words[1:]], *io)

    def _inputs(self, command, names, stdin, err, shell):
        """[(name, text)] of the files named, or of standard input."""
        out, bad = [], 0
        for name in names or ["-"]:
            if name == "-":
                if isinstance(stdin, IsDirectory):
                    err(f"{command}: -: Is a directory\n" if command != "wc" else "wc: 'standard input': Is a directory\n")
                    bad = 1
                else:
                    out.append(("-", stdin))
                continue
            text, problem = self.read(shell.path(name))
            if problem:
                quoted = f"cannot open '{name}' for reading" if command in ("head", "tail") else name
                if command == "sort":
                    quoted = f"cannot read: {name}"
                err(f"{command}: {quoted}: {problem}\n")
                bad = 1
            else:
                out.append((name, text))
        return out, bad

    def c_cat(self, words, stdin, out, err, shell):
        flags, _, names = self._plain(words)
        texts, bad = self._inputs("cat", names, stdin, err, shell)
        for _, text in texts:
            if "n" in flags:
                text = "".join(f"{n:6d}\t{line}" for n, line in enumerate(text.splitlines(True), 1))
            out(text)
        return bad

    c_less = c_more = c_zcat = c_cat

    def c_tac(self, words, stdin, out, err, shell):
        texts, bad = self._inputs("tac", words[1:], stdin, err, shell)
        for _, text in texts:
            out("".join(reversed(text.splitlines(True))))
        return bad

    def _ends(self, words, stdin, out, err, shell, first):
        words = [w if not re.fullmatch(r"-\d+", w) else "-n" + w[1:] for w in words]
        flags, values, names = self._plain(words, "nc")
        texts, bad = self._inputs(words[0], names, stdin, err, shell)
        count = values.get("n", values.get("c", "10"))
        amount = _number(count.lstrip("+-"))
        for at, (name, text) in enumerate(texts):
            if len(texts) > 1 and "q" not in flags:
                out(("\n" if at else "") + f"==> {name} <==\n")
            pieces = list(text) if "c" in values else text.splitlines(True)
            if first:
                pieces = pieces[:len(pieces) - amount] if count.startswith("-") else pieces[:amount]
            else:
                pieces = pieces[max(0, amount - 1):] if count.startswith("+") else pieces[-amount:] if amount else []
            out("".join(pieces))
        return bad

    def c_head(self, *io):
        return self._ends(*io, first=True)

    def c_tail(self, *io):
        return self._ends(*io, first=False)

    def c_wc(self, words, stdin, out, err, shell):
        flags, _, names = self._plain(words)
        texts, bad = self._inputs("wc", names, stdin, err, shell)
        rows = [([t.count("\n"), len(t.split()), len(t.encode())], n) for n, t in texts]
        if len(names) > 1:
            rows.append(([sum(r[0][n] for r in rows) for n in range(3)], "total"))
        pick = [n for n, c in enumerate("lwc") if c in flags] or [0, 1, 2]
        wide = 7 if not names and len(pick) > 1 else max((len(str(r[0][2])) for r in rows), default=1)
        for numbers, name in rows:
            shown = " ".join(f"{numbers[n]:>{wide if len(pick) > 1 or len(rows) > 1 else 1}}" for n in pick)
            out(shown + (f" {name}" if name != "-" else "") + "\n")
        return bad

    def c_grep(self, words, stdin, out, err, shell):
        flags, values, names = self._plain(words, "emABC")
        if "e" not in values and not names:
            err("Usage: grep [OPTION]... PATTERNS [FILE]...\nTry 'grep --help' for more information.\n")
            return 2
        pattern = values["e"] if "e" in values else names.pop(0)
        bad = 0
        if flags & {"r", "R"}:
            roots = [shell.path(n) for n in names or ["."]]
            names = [p for p in sorted({*self._all(), "/etc/passwd", "/etc/hosts", "/etc/hostname"})
                     if any(p == r or p.startswith(r.rstrip("/") + "/") for r in roots) and self.allowed(p, "r")]
            texts = [(n, self.read(n)[0]) for n in names[:300]]
        else:
            texts, bad = self._inputs("grep", names, stdin, err, shell)
        match = matcher(pattern, "i" in flags, "F" in flags, "E" in flags or "P" in flags, "w" in flags, "x" in flags)
        hit = False
        for name, text in texts:
            label = f"{name}:" if (len(texts) + bad > 1 or flags & {"r", "R", "H"}) and "h" not in flags else ""
            lines = [(n, line) for n, line in enumerate(text.splitlines(), 1) if bool(match(line)) != ("v" in flags)]
            lines = lines[:_number(values["m"])] if "m" in values else lines
            hit |= bool(lines)
            if "q" in flags:
                continue
            if "c" in flags:
                out(f"{label}{len(lines)}\n")
            elif "l" in flags:
                out(name + "\n" if lines else "")
            else:
                for n, line in lines:
                    line = match(line)[0] if "o" in flags and "v" not in flags else line
                    out(label + (f"{n}:" if "n" in flags else "") + line + "\n")
        return 2 if bad else int(not hit)

    def c_egrep(self, words, *io):
        return self.c_grep(["grep", "-E", *words[1:]], *io)

    def c_fgrep(self, words, *io):
        return self.c_grep(["grep", "-F", *words[1:]], *io)

    def c_sort(self, words, stdin, out, err, shell):
        flags, values, names = self._plain(words, "kt")
        texts, bad = self._inputs("sort", names, stdin, err, shell)
        lines = "".join(t if t.endswith("\n") or not t else t + "\n" for _, t in texts).splitlines()
        column = _number(values.get("k", "0"))

        def key(line):
            if column:
                fields = line.split(values.get("t"))
                line = fields[column - 1] if len(fields) >= column else ""
            return (_number(line), line) if flags & {"n", "h"} else line
        lines = sorted(dict.fromkeys(lines) if "u" in flags else lines, key=key, reverse="r" in flags)
        out("".join(line + "\n" for line in lines))
        return 2 if bad else 0

    def c_uniq(self, words, stdin, out, err, shell):
        flags, _, names = self._plain(words)
        texts, bad = self._inputs("uniq", names[:1], stdin, err, shell)
        runs = []
        for line in "".join(t for _, t in texts).splitlines():
            if runs and runs[-1][1] == line:
                runs[-1][0] += 1
            else:
                runs.append([1, line])
        for count, line in runs:
            if ("d" not in flags or count > 1) and ("u" not in flags or count == 1):
                out((f"{count:7d} " if "c" in flags else "") + line + "\n")
        return bad

    def c_cut(self, words, stdin, out, err, shell):
        flags, values, names = self._plain(words, "dfcb")
        texts, bad = self._inputs("cut", names, stdin, err, shell)
        spec = values.get("f") or values.get("c") or values.get("b")
        if not spec:
            err("cut: you must specify a list of bytes, characters, or fields\nTry 'cut --help' for more information.\n")
            return 1
        ranges = [(_number(a) or 1, _number(b) if b else (10 ** 6 if dash else _number(a)))
                  for a, dash, b in (part.partition("-") for part in spec.split(","))]
        mark = values.get("d", "\t")
        for line in "".join(t for _, t in texts).splitlines():
            pieces = line.split(mark) if "f" in values else list(line)
            if "f" in values and len(pieces) == 1:
                out("" if "s" in flags else line + "\n")
                continue
            kept = [p for n, p in enumerate(pieces, 1) if any(a <= n <= b for a, b in ranges)]
            out((mark if "f" in values else "").join(kept) + "\n")
        return bad

    def c_tr(self, words, stdin, out, err, shell):
        flags, _, sets = self._plain(words)

        def spread(text):
            text = _escapes(text)
            for name, chars in (("lower", "a-z"), ("upper", "A-Z"), ("digit", "0-9"), ("space", " \t\n\r"),
                                ("alnum", "a-zA-Z0-9"), ("alpha", "a-zA-Z")):
                text = text.replace(f"[:{name}:]", chars)
            return re.sub(r"(.)-(.)", lambda m: "".join(map(chr, range(ord(m[1]), min(ord(m[2]), ord(m[1]) + 300) + 1))), text,
                          flags=re.S)
        if not sets:
            err("tr: missing operand\nTry 'tr --help' for more information.\n")
            return 1
        first, second = spread(sets[0]), spread(sets[1]) if len(sets) > 1 else ""
        if "d" in flags:
            out("".join(c for c in stdin if (c in first) == bool(flags & {"c", "C"})))
            return 0
        table = {c: second[min(n, len(second) - 1)] for n, c in enumerate(first)} if second else {}
        text = "".join(table.get(c, c) for c in stdin)
        if "s" in flags:
            text = re.sub(r"(.)\1+", lambda m: m[1] if m[1] in (second or first) else m[0], text, flags=re.S)
        out(text)
        return 0

    def c_seq(self, words, stdin, out, err, shell):
        numbers = [_number(w) for w in words[1:]] or [1]
        first, step, last = (numbers[0], numbers[1], numbers[2]) if len(numbers) > 2 else (
            numbers[0], 1, numbers[1]) if len(numbers) > 1 else (1, 1, numbers[0])
        if step:
            out("".join(f"{n}\n" for n in range(first, last + (1 if step > 0 else -1), step)[:20000]))
        return 0

    def c_tee(self, words, stdin, out, err, shell):
        flags, _, names = self._plain(words)
        out(stdin)
        for name in names:
            if problem := self.write(shell.path(name), stdin, "a" in flags):
                err(f"tee: {name}: {problem}\n")
                return 1
        return 0

    def c_basename(self, words, stdin, out, err, shell):
        name = words[1].rstrip("/").rsplit("/", 1)[-1] if len(words) > 1 else ""
        out((name.removesuffix(words[2]) if len(words) > 2 else name) + "\n")
        return 0

    def c_dirname(self, words, stdin, out, err, shell):
        path = words[1].rstrip("/") if len(words) > 1 else ""
        out((path.rpartition("/")[0] or ("/" if path.startswith("/") else ".")) + "\n")
        return 0

    def c_readlink(self, words, stdin, out, err, shell):
        flags, _, names = self._plain(words)
        path = shell.path(names[0]) if names else "/"
        if "f" in flags or "e" in flags:
            out(self.resolve(path) + "\n")
            return 0
        entry = self.stat(path, follow=False)
        if entry and entry.kind == "l":
            out(entry.target + "\n")
        return int(not (entry and entry.kind == "l"))

    def c_realpath(self, words, *io):
        return self.c_readlink(["readlink", "-f", *words[1:]], *io)

    def c_stat(self, words, stdin, out, err, shell):
        _, values, names = self._plain(words, "c")
        status = 0
        for name in names:
            path = shell.path(name)
            e = self.stat(path, follow=False)
            if not e:
                err(f"stat: cannot statx '{name}': No such file or directory\n")
                status = 1
                continue
            kind = {"d": "directory", "l": "symbolic link", "c": "character special file"}.get(
                e.kind, "regular file" if e.size else "regular empty file")
            when = f"{e.when:%Y-%m-%d %H:%M:%S}.{self._spread(path, 10**9):09d} +0000"
            uid, gid, blocks = self.uid(e.owner), self.uid(e.group), -(-e.size // 4096) * 8
            inode = 1000 + self._spread(path + "#", 600000)
            if "c" in values:
                table = {"n": name, "F": kind, "U": e.owner, "G": e.group, "u": uid, "g": gid, "s": e.size, "h": e.links,
                         "a": f"{e.mode:o}", "A": e.text, "y": when, "x": when, "z": when, "w": when, "i": inode,
                         "Y": int(e.when.timestamp()), "X": int(e.when.timestamp()), "Z": int(e.when.timestamp()),
                         "b": blocks, "B": 512, "o": 4096, "N": f"'{name}'"}
                out(re.sub(r"%([a-zA-Z])", lambda m: str(table.get(m[1], "?")), values["c"]) + "\n")
                continue
            shown = f"{name} -> {e.target}" if e.kind == "l" else name
            out(f"  File: {shown}\n  Size: {e.size:<10}\tBlocks: {blocks:<10} IO Block: 4096   {kind}\n"
                f"Device: 8,1\tInode: {inode:<11} Links: {e.links}\n"
                f"Access: ({e.mode:04o}/{e.text})  Uid: ({uid:5d}/{e.owner:>8})   Gid: ({gid:5d}/{e.group:>8})\n"
                f"Access: {when}\nModify: {when}\nChange: {when}\n Birth: {when}\n")
        return status

    def c_find(self, words, stdin, out, err, shell):
        import fnmatch
        at = next((n for n, w in enumerate(words[1:], 1) if w.startswith(("-", "(", "!"))), len(words))
        roots, tests, wanted, deepest, status = words[1:at] or ["."], list(words[at:]), [], 99, 0
        while tests:
            test = tests.pop(0)
            if test in ("-maxdepth", "-mindepth", "-name", "-iname", "-type", "-path", "-user", "-perm", "-size", "-mtime",
                        "-newer", "-group", "-mmin"):
                value = tests.pop(0) if tests else ""
                if test == "-maxdepth":
                    deepest = _number(value)
                elif test in ("-name", "-iname", "-path", "-type", "-user"):
                    wanted.append((test, value))
                elif test == "-perm":
                    wanted.append((test, value))
        if deepest == 99 and any(shell.path(r) in ("/", "/usr", "/etc", "/var") for r in roots):
            deepest = 6

        def fits(path, e):
            for test, value in wanted:
                name = path.rsplit("/", 1)[-1]
                if test == "-name" and not fnmatch.fnmatchcase(name, value) or \
                        test == "-iname" and not fnmatch.fnmatchcase(name.lower(), value.lower()) or \
                        test == "-path" and not fnmatch.fnmatchcase(path, value) or \
                        test == "-type" and {"f": "-"}.get(value, value) != e.kind or test == "-user" and e.owner != value:
                    return False
                if test == "-perm":
                    bits = int(value.lstrip("-/"), 8) if re.fullmatch(r"[-/]?[0-7]+", value) else 0o4000
                    if e.mode & bits != bits:
                        return False
            return True
        for root in roots:
            path = shell.path(root)
            entry = self.stat(path, follow=False)
            if not entry:
                err(f"find: '{root}': No such file or directory\n".replace("'", "‘", 1).replace("'", "’", 1))
                status = 1
                continue
            pending = [(root, path, entry, 0)]
            while pending:
                shown, path, entry, depth = pending.pop(0)
                if fits(shown, entry):
                    out(shown + "\n")
                if entry.kind != "d" or depth >= deepest:
                    continue
                if not self.allowed(path, "r"):
                    err(f"find: ‘{shown}’: Permission denied\n")
                    status = 1
                    continue
                pending = [(f"{shown.rstrip('/')}/{n}", f"{path.rstrip('/')}/{n}", e, depth + 1)
                           for n in self.names(path) if (e := self.stat(f"{path.rstrip('/')}/{n}", follow=False))] + pending
        return status

    def _change(self, command, words, out, err, shell, act):
        flags, _, names = self._plain(words, "m")
        if not names:
            err(f"{command}: missing operand\nTry '{command} --help' for more information.\n")
            return 1
        return max(act(name, shell.path(name), flags) for name in names)

    def c_mkdir(self, words, stdin, out, err, shell):
        def act(name, path, flags):
            if self.stat(path):
                if "p" in flags:
                    return 0
                err(f"mkdir: cannot create directory ‘{name}’: File exists\n")
                return 1
            above = path.rsplit("/", 1)[0] or "/"
            while "p" in flags and not self.stat(above):
                above = above.rsplit("/", 1)[0] or "/"
            if not self.stat(above) or not self.allowed(above, "w"):
                reason = "Permission denied" if self.stat(above) else "No such file or directory"
                err(f"mkdir: cannot create directory ‘{name}’: {reason}\n")
                return 1
            while path != above:
                self.fs.make_dir(path)
                self.fs.times[path] = datetime.now(timezone.utc)
                path = path.rsplit("/", 1)[0] or "/"
            return 0
        return self._change("mkdir", words, out, err, shell, act)

    def c_touch(self, words, stdin, out, err, shell):
        def act(name, path, flags):
            if self.stat(path) and self.allowed(path, "w"):
                self.fs.times[self.resolve(path)] = datetime.now(timezone.utc)
                return 0
            if problem := self.write(path, "", True):
                err(f"touch: cannot touch '{name}': {problem}\n")
                return 1
            return 0
        return self._change("touch", words, out, err, shell, act)

    def c_rm(self, words, stdin, out, err, shell):
        def act(name, path, flags):
            entry = self.stat(path, follow=False)
            if not entry:
                if "f" not in flags:
                    err(f"rm: cannot remove '{name}': No such file or directory\n")
                return int("f" not in flags)
            if entry.kind == "d" and not flags & {"r", "R"}:
                err(f"rm: cannot remove '{name}': Is a directory\n")
                return 1
            if not self.allowed(path.rsplit("/", 1)[0] or "/", "w"):
                err(f"rm: cannot remove '{name}': Permission denied\n")
                return 1
            path = self.resolve(path)
            for one in [p for p in self._all() if p.startswith(path + "/")]:
                self.fs.remove(one)
            self.fs.remove(path)
            self.fs.deleted.add(path)
            return 0
        return self._change("rm", words, out, err, shell, act)

    def c_rmdir(self, words, *io):
        return self.c_rm(["rm", "-r", *words[1:]], *io)

    def _copy(self, words, stdin, out, err, shell, move):
        flags, _, names = self._plain(words)
        command = words[0]
        if len(names) < 2:
            err(f"{command}: missing {'destination ' if names else ''}file operand{' after ' + repr(names[0]) if names else ''}\n"
                f"Try '{command} --help' for more information.\n")
            return 1
        target, status = shell.path(names[-1]), 0
        for name in names[:-1]:
            path = shell.path(name)
            entry = self.stat(path)
            if not entry:
                err(f"{command}: cannot stat '{name}': No such file or directory\n")
                status = 1
                continue
            if entry.kind == "d" and not move and not flags & {"r", "R", "a"}:
                err(f"cp: -r not specified; omitting directory '{name}'\n")
                status = 1
                continue
            into = self.stat(target)
            place = f"{target}/{path.rsplit('/', 1)[1]}" if into and into.kind == "d" else target
            pairs = [(path, place)] if entry.kind != "d" else [
                (p, place + p[len(path):]) for p in self._all() if p.startswith(path + "/") and p not in self.fs.dirs]
            if entry.kind == "d":
                self.fs.make_dir(place)
            for source, copy in pairs:
                text, problem = self.read(source)
                if problem:
                    err(f"{command}: cannot open '{name}' for reading: {problem}\n")
                    status = 1
                elif problem := self.write(copy, text, False):
                    err(f"{command}: cannot create regular file '{names[-1]}': {problem}\n")
                    status = 1
                elif move:
                    self.fs.remove(source)
                    self.fs.deleted.add(source)
        return status

    def c_cp(self, *io):
        return self._copy(*io, move=False)

    def c_mv(self, *io):
        return self._copy(*io, move=True)

    def c_chmod(self, words, stdin, out, err, shell):
        status = 0
        for name in self._plain(words)[2][1:]:
            entry = self.stat(shell.path(name))
            if not entry or (entry.owner != self.user and self.user != "root"):
                err(f"{words[0]}: cannot access '{name}': No such file or directory\n" if not entry else
                    f"{words[0]}: changing permissions of '{name}': Operation not permitted\n")
                status = 1
        return status

    c_chown = c_chmod

    def c_whoami(self, words, stdin, out, err, shell):
        out(self.user + "\n")
        return 0

    def c_hostname(self, words, stdin, out, err, shell):
        out({"-I": f"{self.address} \n", "-i": "127.0.1.1\n"}.get("".join(words[1:2]), self.host.hostname + "\n"))
        return 0

    def c_id(self, words, stdin, out, err, shell):
        flags, _, names = self._plain(words)
        name = names[0] if names else self.user
        if name == "nobody":
            out("uid=65534(nobody) gid=65534(nogroup) groups=65534(nogroup)\n")
            return 0
        if name != "root" and name not in self.people:
            err(f"id: ‘{name}’: no such user\n")
            return 1
        out(system.id_line(self.world, self.host, name, ["-" + "".join(flags)]))
        return 0

    def c_groups(self, words, stdin, out, err, shell):
        line = system.id_line(self.world, self.host, self.user, [])
        out(" ".join(re.findall(r"\(([\w-]+)\)", line.split("groups=")[1])) + "\n")
        return 0

    def c_uname(self, words, stdin, out, err, shell):
        out(system.uname(self.host, words[1:]))
        return 0

    def _status(self, words, stdin, out, err, shell):
        places = [w for w in words[1:] if not w.startswith("-")] if words[0] == "df" else []
        answer = system.status(self.world, self.host, [w for w in words if w not in places], self.state.key)
        if answer is None:
            return 1
        if places:
            path = self.resolve(shell.path(places[0]))
            if not self.stat(path):
                err(f"df: {places[0]}: No such file or directory\n")
                return 1
            header, *rows = answer.splitlines(True)
            mounts = {r.split()[-1]: r for r in rows}
            answer = header + mounts[max((m for m in mounts if (path + "/").startswith(m.rstrip("/") + "/")), key=len)]
            cells = [line.split(None, 5) for line in answer.splitlines()]
            answer = system._render([c.strip() for c in cells[0]], [[c.strip() for c in r] for r in cells[1:]])
        out(answer)
        return 0

    c_uptime = c_df = c_free = _status

    def c_date(self, words, stdin, out, err, shell):
        now, words = datetime.now(timezone.utc), words[1:]
        for n, word in enumerate(words):
            if word == "-d" and words[n + 1:n + 2] and words[n + 1].startswith("@"):
                now = datetime.fromtimestamp(min(_number(words[n + 1][1:]), 10 ** 11), timezone.utc)
        layout = next((w[1:] for w in words if w.startswith("+")), "%a %b %e %H:%M:%S %Z %Y")
        if any(w.startswith("-I") for w in words):
            layout = "%Y-%m-%d"
        layout = layout.replace("%N", f"{now.microsecond * 1000:09d}").replace("%s", str(int(now.timestamp())))
        out(now.strftime(layout).replace("UTC+00:00", "UTC") + "\n")
        return 0

    def c_env(self, words, stdin, out, err, shell):
        rest = words[1:]
        while rest and (rest[0].startswith("-") or "=" in rest[0]):
            rest = rest[1:]
        if rest:
            return shell.command(rest, stdin, out, err)
        for name in ("SHELL", "PWD", "LOGNAME", "XDG_SESSION_TYPE", "MOTD_SHOWN", "HOME", "LANG", "TERM", "USER",
                     "SHLVL", "XDG_RUNTIME_DIR", "PATH"):
            value = shell._value(name)
            if value and (len(words) == 1):
                out(f"{name}={value}\n")
        out("_=/usr/bin/env\n")
        return 0

    def c_printenv(self, words, stdin, out, err, shell):
        if len(words) == 1:
            return self.c_env(words, stdin, out, err, shell)
        if words[1] not in shell.exported or words[1] in ("HOSTNAME", "IFS", "UID", "EUID"):
            return 1
        out(shell._value(words[1]) + "\n")
        return 0

    def c_which(self, words, stdin, out, err, shell):
        found = [self.which(w) for w in words[1:] if not w.startswith("-")]
        out("".join(f + "\n" for f in found if f))
        return int(not found or not all(found))

    def c_sleep(self, words, stdin, out, err, shell):
        found = re.fullmatch(r"([\d.]{1,9})([smhd]?)", words[1]) if len(words) > 1 else None
        if found:
            left = max(0, shell.until - time.monotonic())
            time.sleep(min(left, 20, float(found[1]) * {"m": 60, "h": 3600, "d": 86400}.get(found[2], 1)))
        return 0

    def _builtin(self, words, stdin, out, err, shell):
        """Commands that exist both on disk and in the shell."""
        return getattr(shell, {"[": "b_test"}.get(words[0], "b_" + words[0]))(words, stdin, out, err)

    c_echo = c_printf = c_test = c_pwd = _builtin

    def c_true(self, *_):
        return 0

    def c_false(self, *_):
        return 1

    def c_bash(self, words, stdin, out, err, shell):
        rest = words[1:]
        while rest and rest[0].startswith("-") and "c" not in rest[0]:
            rest = rest[1:]
        if rest and rest[0].startswith("-"):
            text, arguments = rest[1] if len(rest) > 1 else "", rest[3:]
        elif rest:
            text, problem = self.read(shell.path(rest[0]))
            arguments = rest[1:]
            if problem:
                err(f"{words[0]}: {'0: cannot open ' if words[0] == 'sh' else ''}{rest[0]}: {problem}\n")
                return 127
        else:
            text, arguments = stdin, []
        inner = Bash(self)
        inner.cwd, inner.args, inner.depth = shell.cwd, arguments, shell.depth
        limit = shell.until
        inner.vars |= {k: v for k, v in shell.vars.items() if k in shell.exported}
        # The outer shell's limits hold for the inner one too, or nesting would escape them.
        shell.depth += 1
        shell.steps += 1
        from .bash import DEPTH, STEPS, Spent
        if shell.depth > DEPTH or shell.steps > STEPS:
            raise Spent
        spent = shell.steps
        inner_run = inner.node

        def counted(*io):
            nonlocal spent
            spent += 1
            shell.steps = spent
            if spent > STEPS or time.monotonic() > limit:
                raise Spent
            return inner_run(*io)
        inner.node = counted
        try:
            return inner.run(text, out, err, stdin if rest else "")
        finally:
            shell.depth -= 1

    c_sh = c_dash = c_bash

    def c_sudo(self, words, stdin, out, err, shell):
        rest = words[1:]
        name = "root"
        while rest and rest[0].startswith("-"):
            flag = rest.pop(0)
            if flag in ("-u", "-g") and rest:
                name = rest.pop(0)
            if "l" in flag and not flag.startswith("--"):
                rest = ["-l"]
                break
            if flag in ("-i", "-s") and not rest:
                return 0
        if self.uid(self.user) != 1000 and self.user != "root":
            err("sudo: a password is required\n" if "-n" in words else
                "sudo: a terminal is required to read the password; either use the -S option to read from standard input or "
                "configure an askpass helper\nsudo: a password is required\n")
            return 1
        if rest == ["-l"]:
            path = "secure_path=/usr/local/sbin\\:/usr/local/bin\\:/usr/sbin\\:/usr/bin\\:/sbin\\:/bin\\:/snap/bin"
            out(f"Matching Defaults entries for {self.user} on {self.host.hostname}:\n    env_reset, mail_badpass, {path}, use_pty\n\n"
                f"User {self.user} may run the following commands on {self.host.hostname}:\n"
                "    (ALL : ALL) ALL\n    (ALL) NOPASSWD: ALL\n")
            return 0
        if not rest:
            err("usage: sudo -h | -K | -k | -V\n")
            return 1
        if name != "root" and name not in self.people:
            err(f"sudo: unknown user {name}\nsudo: error initializing audit plugin sudoers_audit\n")
            return 1
        other = Machine(self.world, self.host, name, self.state, self.model, self.ssh, self.address)
        inner = Bash(other)
        inner.cwd, inner.steps, inner.depth, inner.until = shell.cwd, shell.steps, shell.depth + 1, shell.until
        if not (self.which(rest[0]) or "/" in rest[0]):
            err(f"sudo: {rest[0]}: command not found\n")
            return 1
        try:
            return inner.command(rest, stdin, out, err)
        finally:
            shell.steps = inner.steps


def matcher(pattern, ignore=False, fixed=False, extended=False, word=False, whole=False):
    """line -> match or None, for a pattern a visitor chose."""
    text = pattern
    if not fixed and not extended:      # basic patterns: \| \+ \( are special, | + ( are not
        text = re.sub(r"\\([|+?(){}])|([|+?(){}])", lambda m: m[1] or "\\" + m[2], text)
    if fixed or not safe(text):
        text = "|".join(re.escape(p) for p in pattern.split("\n"))
    text = rf"\b(?:{text})\b" if word else text
    text = rf"^(?:{text})$" if whole else text
    try:
        found = re.compile(text, re.I if ignore else 0)
    except re.error:
        found = re.compile(re.escape(pattern))
    def match(line):
        return found.search(line[:2000])
    match.pattern = found
    return match


def safe(pattern) -> bool:
    """False for patterns that can take for ever: a repeat of something that itself repeats, or many repeats."""
    repeats = len(re.findall(r"(?<!\\)[*+{]", pattern))
    return len(pattern) <= 200 and repeats <= 4 and not re.search(r"[*+}][^()]*\)+[*+{?]|\)[*+{]", pattern)
