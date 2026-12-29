"""The commands of a first look around, answered from what the host is known to be."""
import base64
import hashlib
import re
from datetime import datetime, timedelta, timezone

from . import system
from .bash import _number

NIC = "enp6s18"
# (user, memory in kB, terminal, state, command): what a stock Ubuntu 24.04 server runs.
PROCESSES = [
    ("root", 22248, 13384, "?", "Ss", "/sbin/init"),
    ("root", 0, 0, "?", "S", "[kthreadd]"),
    ("root", 0, 0, "?", "S", "[pool_workqueue_release]"),
    ("root", 0, 0, "?", "I<", "[kworker/R-rcu_g]"),
    ("root", 0, 0, "?", "I<", "[kworker/R-rcu_p]"),
    ("root", 0, 0, "?", "I<", "[kworker/R-slub_]"),
    ("root", 0, 0, "?", "I<", "[kworker/R-netns]"),
    ("root", 0, 0, "?", "I<", "[kworker/R-mm_pe]"),
    ("root", 0, 0, "?", "S", "[ksoftirqd/0]"),
    ("root", 0, 0, "?", "I", "[rcu_preempt]"),
    ("root", 0, 0, "?", "S", "[migration/0]"),
    ("root", 0, 0, "?", "S", "[kswapd0]"),
    ("root", 0, 0, "?", "S", "[jbd2/sda1-8]"),
    ("root", 42184, 16908, "?", "S<s", "/usr/lib/systemd/systemd-journald"),
    ("root", 289124, 27460, "?", "SLsl", "/sbin/multipathd -d -s"),
    ("root", 26504, 8244, "?", "Ss", "/usr/lib/systemd/systemd-udevd"),
    ("systemd+", 19012, 9536, "?", "Ss", "/usr/lib/systemd/systemd-networkd"),
    ("systemd+", 21336, 12948, "?", "Ss", "/usr/lib/systemd/systemd-resolved"),
    ("systemd+", 91032, 7952, "?", "Ssl", "/usr/lib/systemd/systemd-timesyncd"),
    ("message+", 9956, 5720, "?", "Ss", "@dbus-daemon --system --address=systemd: --nofork --nopidfile --systemd-activation --syslog-only"),
    ("polkitd", 308180, 8248, "?", "Ssl", "/usr/lib/polkit-1/polkitd --no-debug"),
    ("root", 17624, 8128, "?", "Ss", "/usr/lib/systemd/systemd-logind"),
    ("root", 469108, 13856, "?", "Ssl", "/usr/libexec/udisks2/udisksd"),
    ("root", 110008, 23064, "?", "Ssl", "/usr/bin/python3 /usr/share/unattended-upgrades/unattended-upgrade-shutdown --wait-for-signal"),
    ("syslog", 222512, 6388, "?", "Ssl", "/usr/sbin/rsyslogd -n -iNONE"),
    ("root", 7224, 2748, "?", "Ss", "/usr/sbin/cron -f -P"),
    ("root", 6148, 2160, "ttyS0", "Ss+", "/sbin/agetty -o -p -- \\u --keep-baud 115200,57600,38400,9600 - vt220"),
    ("root", 6104, 2100, "tty1", "Ss+", "/sbin/agetty -o -p -- \\u --noclear - linux"),
    ("root", 12020, 7936, "?", "Ss", "sshd: /usr/sbin/sshd -D [listener] 0 of 10-100 startups"),
]
SERVICE_PROCESSES = {
    "nginx": [("root", 11160, 1720, "?", "Ss", "nginx: master process /usr/sbin/nginx -g daemon on; master_process on;"),
              ("www-data", 12880, 4600, "?", "S", "nginx: worker process")],
    "smbd": [("root", 86308, 23104, "?", "Ss", "/usr/sbin/smbd --foreground --no-process-group")],
}
UNITS = [("cron", "Regular background program processing daemon"), ("dbus", "D-Bus System Message Bus"),
         ("getty@tty1", "Getty on tty1"), ("multipathd", "Device-Mapper Multipath Device Controller"),
         ("polkit", "Authorization Manager"), ("rsyslog", "System Logging Service"),
         ("serial-getty@ttyS0", "Serial Getty on ttyS0"), ("ssh", "OpenBSD Secure Shell server"),
         ("systemd-journald", "Journal Service"), ("systemd-logind", "User Login Management"),
         ("systemd-networkd", "Network Configuration"), ("systemd-resolved", "Network Name Resolution"),
         ("systemd-timesyncd", "Network Time Synchronization"),
         ("systemd-udevd", "Rule-based Manager for Device Events and Files"), ("udisks2", "Disk Manager"),
         ("unattended-upgrades", "Unattended Upgrades Shutdown")]
MOUNTS = """sysfs on /sys type sysfs (rw,nosuid,nodev,noexec,relatime)
proc on /proc type proc (rw,nosuid,nodev,noexec,relatime)
devpts on /dev/pts type devpts (rw,nosuid,noexec,relatime,gid=5,mode=620,ptmxmode=000)
efivarfs on /sys/firmware/efi/efivars type efivarfs (rw,nosuid,nodev,noexec,relatime)
/dev/sda1 on / type ext4 (rw,relatime,discard,errors=remount-ro,commit=30)
securityfs on /sys/kernel/security type securityfs (rw,nosuid,nodev,noexec,relatime)
tmpfs on /dev/shm type tmpfs (rw,nosuid,nodev,inode64)
tmpfs on /run/lock type tmpfs (rw,nosuid,nodev,noexec,relatime,size=5120k,inode64)
cgroup2 on /sys/fs/cgroup type cgroup2 (rw,nosuid,nodev,noexec,relatime,nsdelegate,memory_recursiveprot)
/dev/sda16 on /boot type ext4 (rw,relatime)
/dev/sda15 on /boot/efi type vfat (rw,relatime,fmask=0077,dmask=0077,codepage=437,iocharset=iso8859-1,shortname=mixed,errors=remount-ro)
"""


class Recon:
    @property
    def link(self):
        """(hardware address, prefix length) of this decoy's network card."""
        if self.address in self.state.links:
            return self.state.links[self.address]
        tail = ":".join(f"{self.number(f'mac{n}', 256):02x}" for n in range(3))
        return "bc:24:11:" + tail, 24

    def network(self):
        import ipaddress
        return ipaddress.ip_network(f"{self.address}/{self.link[1]}", strict=False)

    @property
    def booted(self):
        offset = 3600 + system._int(self.state.key, self.host, "uptime", 75 * 86400)     # as uptime says
        return min(self.world.as_of - timedelta(seconds=offset), datetime.now(timezone.utc) - timedelta(seconds=61))

    def services(self):
        return sorted({(s.port, s.name) for s in self.world.services if s.host_id == self.host.id})

    def c_ip(self, words, stdin, out, err, shell):
        flags = [w for w in words[1:] if w.startswith("-")]
        rest = [w for w in words[1:] if not w.startswith("-")] or ["help"]
        mac, prefix = self.link
        net = self.network()
        thing = rest[0]
        if thing in ("a", "ad", "addr", "address", "l", "link"):
            links = thing.startswith("l")
            if "-br" in flags or "-brief" in flags:
                shown = "<LOOPBACK,UP,LOWER_UP>", "<BROADCAST,MULTICAST,UP,LOWER_UP>"
                out(f"{'lo':<16} {'UNKNOWN':<14} " + (f"00:00:00:00:00:00 {shown[0]} \n" if links else "127.0.0.1/8 ::1/128 \n"))
                out(f"{NIC:<16} {'UP':<14} " + (f"{mac} {shown[1]} \n" if links else f"{self.address}/{prefix} \n"))
            elif "-o" in flags and not links:
                out(f"1: lo    inet 127.0.0.1/8 scope host lo\\       valid_lft forever preferred_lft forever\n"
                    f"2: {NIC}    inet {self.address}/{prefix} scope global {NIC}\\       valid_lft forever preferred_lft forever\n")
            else:
                life = "       valid_lft forever preferred_lft forever\n"
                only = next((w for w in rest[1:] if w in ("lo", NIC)), None)
                if only != NIC:
                    out("1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 qdisc noqueue state UNKNOWN " + (
                        "mode DEFAULT " if links else "") + "group default qlen 1000\n"
                        "    link/loopback 00:00:00:00:00:00 brd 00:00:00:00:00:00\n" + ("" if links else
                        f"    inet 127.0.0.1/8 scope host lo\n{life}    inet6 ::1/128 scope host noprefixroute \n{life}"))
                if only != "lo":
                    out(f"2: {NIC}: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc fq_codel state UP " + (
                        "mode DEFAULT " if links else "") + f"group default qlen 1000\n    link/ether {mac} brd ff:ff:ff:ff:ff:ff\n"
                        + ("" if links else f"    inet {self.address}/{prefix} scope global {NIC}\n{life}"))
        elif thing in ("r", "ro", "route"):
            out(f"{net} dev {NIC} proto kernel scope link src {self.address} \n")
        elif thing in ("n", "neigh", "neighbour", "neighbor"):
            pass
        else:
            err(f'Object "{thing}" is unknown, try "ip help".\n')
            return 1
        return 0

    def c_ss(self, words, stdin, out, err, shell):
        flags = "".join(w[1:] for w in words[1:] if w.startswith("-") and not w.startswith("--"))
        listening = [("tcp", "4096", "127.0.0.54:53", "0.0.0.0:*"), ("tcp", "4096", "127.0.0.53%lo:53", "0.0.0.0:*")]
        for port, name in self.services():
            many = "511" if name == "nginx" else "4096" if name == "sshd" else "50"
            listening += [("tcp", many, f"0.0.0.0:{port}", "0.0.0.0:*"), ("tcp", many, f"[::]:{port}", "[::]:*")]
        rows = [r for r in listening if "l" in flags or "a" in flags] if "t" in flags or "u" not in flags else []
        kind = "u" in flags and "t" in flags
        out(("Netid " if kind else "") + "State  Recv-Q Send-Q Local Address:Port Peer Address:PortProcess\n")
        for proto, many, local, peer in sorted(rows, key=lambda r: "[" in r[2]):
            out((f"{proto:<5} " if kind else "") + f"LISTEN 0      {many:<6} {local:>18} {peer:>16}          \n")
        return 0

    def c_netstat(self, words, stdin, out, err, shell):
        return 127

    def _processes(self, shell, command):
        rows, pid = [], 0
        stock = PROCESSES + [p for _, name in self.services() for p in SERVICE_PROCESSES.get(name, [])]
        for n, (user, vsz, rss, tty, state, text) in enumerate(stock):
            pid += 1 if n < 2 else 1 + self.number(f"pid{n}", 9 if text.startswith("[") else 60)
            rows.append([user, pid, vsz, rss, tty, state, self.booted, text])
        now, tty = datetime.now(timezone.utc), "pts/0" if shell.interactive else "?"
        name = self.user if len(self.user) <= 8 else self.user[:7] + "+"
        rows += [["root", self.pid - 90, 14692, 10112, "?", "Ss", now, f"sshd: {self.user} [priv]"],
                 [name, self.pid - 60, 20204, 11264, "?", "Ss", now, "/usr/lib/systemd/systemd --user"],
                 [name, self.pid - 58, 21148, 3516, "?", "S", now, "(sd-pam)"],
                 [name, self.pid - 3, 14948, 6912, "?", "S", now, f"sshd: {self.user}@{'pts/0' if shell.interactive else 'notty'}"],
                 [name, self.pid, 8652, 5376, tty, "Ss", now, "-bash" if shell.interactive else f"bash -c {command}"],
                 [name, self.pid + 12, 10884, 4352, tty, "R+" if shell.interactive else "R", now, command]]
        return rows

    def c_ps(self, words, stdin, out, err, shell):
        flags = "".join(w.lstrip("-") for w in words[1:])
        rows = self._processes(shell, " ".join(words))
        total = system._memory(self.state.key, self.host)["total"] * 1024
        today = datetime.now(timezone.utc).date()
        if "u" in flags and "a" in flags:
            out("USER         PID %CPU %MEM    VSZ   RSS TTY      STAT START   TIME COMMAND\n")
            for user, pid, vsz, rss, tty, state, since, text in rows:
                start = f"{since:%H:%M}" if since.date() == today else f"{since:%b%d}" if since.year == today.year else f"{since.year}"
                spent = f"0:{self.number(f'cpu{text}', 25) if vsz and since == self.booted else 0:02d}"
                out(f"{user:<8} {pid:7d}  0.0 {rss * 100 / total:4.1f} {vsz:6d} {rss:5d} {tty:<8} {state:<4} {start:>5} {spent:>6} {text}\n")
        elif "f" in flags:
            out("UID          PID    PPID  C STIME TTY          TIME CMD\n")
            for user, pid, vsz, rss, tty, state, since, text in rows:
                start = f"{since:%H:%M}" if since.date() == today else f"{since:%b%d}"
                parent = 0 if pid <= 2 else 2 if text.startswith("[") else 1 if since == self.booted else self.pid - 3
                out(f"{user:<8} {pid:7d} {parent:7d}  0 {start:>5} {tty:<8} 00:00:00 {text}\n")
        else:
            every = "e" in flags or "A" in flags
            out("    PID TTY          TIME CMD\n")
            for user, pid, vsz, rss, tty, state, since, text in rows if every else rows[-2:]:
                name = text.strip("[]").split()[0].rsplit("/", 1)[-1].rstrip(":").lstrip("-@")[:15]
                out(f"{pid:7d} {tty:<8} 00:00:00 {name}\n")
        return 0

    def c_pgrep(self, words, stdin, out, err, shell):
        flags, _, names = self._plain(words)
        hits = [r for r in self._processes(shell, " ".join(words))[:-1] if names and names[-1] in r[7]]
        for r in hits:
            out(f"{r[1]}" + (f" {r[7]}" if "a" in flags else "") + "\n")
        return int(not hits)

    def c_w(self, words, stdin, out, err, shell):
        out(system.status(self.world, self.host, ["uptime"], self.state.key))
        out("USER     TTY      FROM             LOGIN@   IDLE   JCPU   PCPU  WHAT\n")
        return 0

    def c_who(self, *_):
        return 0

    c_users = c_who

    def c_last(self, words, stdin, out, err, shell):
        kernel = system.uname(self.host, ["-r"]).strip()[:16]
        out(f"reboot   system boot  {kernel} {self.booted:%a %b} {self.booted.day:2d} {self.booted:%H:%M}   still running\n"
            f"\nwtmp begins {self.host.created_at:%a %b} {self.host.created_at.day:2d} {self.host.created_at:%H:%M:%S %Y}\n")
        return 0

    def c_crontab(self, words, stdin, out, err, shell):
        if "-l" in words:
            err(f"no crontab for {self.user}\n")
            return 1
        return 0

    def c_systemctl(self, words, stdin, out, err, shell):
        rest = [w for w in words[1:] if not w.startswith("-")]
        units = dict(UNITS) | {name: name for _, name in self.services() if name != "sshd"}
        name = rest[1].removesuffix(".service") if len(rest) > 1 else ""
        name = "ssh" if name == "sshd" else name
        if "--failed" in words:
            out("  UNIT LOAD ACTIVE SUB DESCRIPTION\n\n0 loaded units listed.\n")
        elif not rest or rest[0] == "list-units":
            wide = max(len(u) for u in units) + 8
            out(f"  {'UNIT':<{wide}} LOAD   ACTIVE SUB     DESCRIPTION\n")
            for unit, text in sorted(units.items()):
                out(f"  {unit + '.service':<{wide}} loaded active running {text}\n")
            out("\nLegend: LOAD   → Reflects whether the unit definition was properly loaded.\n"
                "        ACTIVE → The high-level unit activation state, i.e. generalization of SUB.\n"
                "        SUB    → The low-level unit activation state, values depend on unit type.\n\n"
                f"{len(units)} loaded units listed.\n")
        elif rest[0] == "is-active":
            out("active\n" if name in units else "inactive\n")
            return 0 if name in units else 3
        elif rest[0] == "is-enabled":
            if name not in units:
                err(f"Failed to get unit file state for {name}.service: No such file or directory\n")
                return 1
            out("enabled\n")
        elif rest[0] == "status":
            if name not in units:
                err(f"Unit {name}.service could not be found.\n")
                return 4
            age = datetime.now(timezone.utc) - self.booted
            ago = f"{age.days} days ago" if age.days > 1 else f"{age.seconds // 3600}h ago"
            out(f"● {name}.service - {units[name]}\n     Loaded: loaded (/usr/lib/systemd/system/{name}.service; enabled; preset: enabled)\n"
                f"     Active: active (running) since {self.booted:%a %Y-%m-%d %H:%M:%S} UTC; {ago}\n")
        elif self.user != "root" and rest[0] in ("start", "stop", "restart", "reload", "enable", "disable"):
            err(f"Failed to {rest[0]} {name}.service: Interactive authentication required.\n"
                f"See system logs and 'systemctl status {name}.service' for details.\n")
            return 1
        return 0

    def c_lsblk(self, words, stdin, out, err, shell):
        total = system._disk(self.state.key, self.host)[0]
        size = -(-total // 1048576)
        out("NAME    MAJ:MIN RM  SIZE RO TYPE MOUNTPOINTS\n"
            f"sda       8:0    0 {size + 1:4d}G  0 disk \n├─sda1    8:1    0 {size:4d}G  0 part /\n"
            "├─sda14   8:14   0    4M  0 part \n├─sda15   8:15   0  106M  0 part /boot/efi\n"
            "└─sda16 259:0    0  913M  0 part /boot\nsr0      11:0    1    4M  1 rom  \n")
        return 0

    def c_mount(self, words, stdin, out, err, shell):
        out(MOUNTS)
        return 0

    def c_hostnamectl(self, words, stdin, out, err, shell):
        ident = hashlib.sha256(self.state.key + self.host.id.encode()).hexdigest()
        out(f" Static hostname: {self.host.hostname}\n       Icon name: computer-vm\n         Chassis: vm 🖴\n"
            f"      Machine ID: {ident[:32]}\n         Boot ID: {ident[32:]}\n  Virtualization: kvm\n"
            f"Operating System: Ubuntu {self.host.os.split('-')[-1]} LTS\n"
            f"          Kernel: Linux {system.uname(self.host, ['-r']).strip()}\n    Architecture: x86-64\n")
        return 0

    def c_du(self, words, stdin, out, err, shell):
        flags, _, names = self._plain(words, "d")
        status = 0
        for name in names or ["."]:
            path = self.resolve(shell.path(name))
            if not self.stat(path):
                err(f"du: cannot access '{name}': No such file or directory\n")
                status = 1
                continue
            inside = [p for p in self._all() if p.startswith(path.rstrip("/") + "/")] + [
                f"{path.rstrip('/')}/{n}" for n in self.names(path)]
            size = 4 + sum(-(-e.size // 4096) * 4 for p in set(inside) if (e := self.stat(p, follow=False)) and e.kind != "l")
            out(f"{system._human1024(size) if 'h' in flags else size}\t{name}\n")
        return status

    def _digest(self, words, stdin, out, err, shell):
        texts, bad = self._inputs(words[0], [w for w in words[1:] if not w.startswith("-")], stdin, err, shell)
        for name, text in texts:
            out(f"{hashlib.new(words[0].removesuffix('sum'), text.encode()).hexdigest()}  {name}\n")
        return bad

    c_md5sum = c_sha1sum = c_sha256sum = _digest

    def c_base64(self, words, stdin, out, err, shell):
        flags, _, names = self._plain(words, "w")
        texts, bad = self._inputs("base64", names[:1], stdin, err, shell)
        for _, text in texts:
            if flags & {"d", "D", "--decode"}:
                try:
                    out(base64.b64decode(text).decode("utf-8", "replace"))
                except ValueError:
                    err("base64: invalid input\n")
                    return 1
            else:
                code = base64.b64encode(text.encode()).decode()
                out("".join(code[n:n + 76] + "\n" for n in range(0, len(code), 76)))
        return bad

    def c_xargs(self, words, stdin, out, err, shell):
        words, size, mark = words[1:], 0, ""
        while words and words[0].startswith("-"):
            flag = words.pop(0)
            if flag[:2] in ("-I", "-n", "-P", "-d", "-L"):
                value = flag[2:] or (words.pop(0) if words else "")
                size, mark = _number(value) if flag[:2] == "-n" else size, value if flag[:2] == "-I" else mark
        words = words or ["echo"]
        if mark:
            lines = [x.strip() for x in stdin.splitlines() if x.strip()]
            return max((shell.command([w.replace(mark, x) for w in words], "", out, err) for x in lines[:500]), default=0)
        items = stdin.replace("\0", "\n").split()
        groups = [items[n:n + size] for n in range(0, len(items), size)] if size else [items]
        return 123 if any([shell.command([*words, *g], "", out, err) for g in groups[:500]]) else 0

    def c_sed(self, words, stdin, out, err, shell):
        flags, values, names = self._plain(words, "e")
        script = values["e"] if "e" in values else names.pop(0) if names else ""
        texts, bad = self._inputs("sed", names, stdin, err, shell)
        lines = "".join(t for _, t in texts).splitlines()
        steps = []
        for part in re.split(r";(?![^/]*/[gip\d]*(?:;|$))", script):
            found = re.fullmatch(r"\s*(?:(\d+|\$)(?:,(\d+|\$))?|/((?:[^/\\]|\\.)*)/)?\s*(?:([pdq])|s(.)(.*?)\5(.*?)\5([gip\d]*))\s*", part)
            if not found:
                return 1
            steps.append(found.groups())
        from .machine import matcher
        for n, line in enumerate(lines, 1):
            gone = stop = False
            for first, last, pattern, letter, _, old, new, how in steps:
                at = lambda v: len(lines) if v == "$" else int(v)
                if first and not at(first) <= n <= at(last or first) or pattern and not matcher(pattern, extended="E" in flags)(line):
                    continue
                if letter == "p":
                    out(line + "\n")
                elif letter == "d":
                    gone = True
                elif letter == "q":
                    stop = True
                elif old is not None:
                    find, before = matcher(old, "i" in how.lower(), extended=bool(flags & {"E", "r"})), line
                    fill = lambda m: re.sub(r"\\(\d)|(?<!\\)&", lambda r: (m[int(r[1])] or "") if r[1] and int(r[1]) <= m.re.groups else m[0], new)
                    line = find.pattern.sub(fill, line, count=0 if "g" in how else 1)
                    if "p" in how and line != before:
                        out(line + "\n")
            if not gone and "n" not in flags:
                out(line + "\n")
            if stop:
                break
        return bad

    def c_awk(self, words, stdin, out, err, shell):
        """Only the everyday form: [condition] {print fields}."""
        flags, values, names = self._plain(words, "Fv")
        script = names.pop(0) if names else ""
        found = re.fullmatch(r"\s*(?:/((?:[^/\\]|\\.)*)/|NR\s*([=><!]=?)\s*(\d+)|\$(\d+)\s*(==|!=)\s*\"([^\"]*)\")?\s*(?:\{\s*print\s*([^{};|>]*?);?\s*\})?\s*", script)
        if not found or not script.strip():
            return 1
        from .machine import matcher
        pattern, op, number, column, compare, value, shown = found.groups()
        texts, bad = self._inputs("awk", names, stdin, err, shell)
        mark = values.get("F")
        for n, line in enumerate("".join(t for _, t in texts).splitlines(), 1):
            fields = line.split(mark) if mark and mark != " " else line.split()
            field = lambda k: line if k == 0 else fields[k - 1] if k <= len(fields) else ""
            if pattern is not None and not matcher(pattern, extended=True)(line) or op and not {
                    "==": n == int(number), ">": n > int(number), "<": n < int(number), ">=": n >= int(number),
                    "<=": n <= int(number), "!=": n != int(number)}.get(op, True) or \
                    column and (field(int(column)) == value) != (compare == "=="):
                continue
            pieces = []
            for part in re.split(r",(?=(?:[^\"]*\"[^\"]*\")*[^\"]*$)", shown or "$0"):
                pieces.append("".join(
                    text.replace("\\t", "\t").replace("\\n", "\n") if quote else field(int(k)) if k else
                    str(len(fields)) if word == "NF" else field(len(fields)) if word == "$NF" else str(n) if word == "NR" else ""
                    for quote, text, k, word in re.findall(r"(\")([^\"]*)\"|\$(\d+)|(\$NF|NF|NR)", part)))
            out(" ".join(pieces) + "\n")
        return bad

    c_gawk = c_mawk = c_awk
