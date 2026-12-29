"""What a person leaves in a shell's history: their own few habits, on this host's own files.

A phrase list shared by all decoys sorts them from real hosts at a glance, so each host gets a
few topics, its own arguments and its own length. Commands name only files and services that
the host has.
"""
WORDS = ("error timeout failed refused denied retry warn slow lock expired full stale missing "
         "root cron session disk killed reset invalid orphan").split()
PACKAGES = ("htop ncdu jq tmux tree curl rsync unzip vim git lsof strace iotop sysstat dnsutils "
            "net-tools mtr-tiny ripgrep fzf python3-venv python3-pip needrestart acl zip").split()
UNITS = "ssh cron systemd-timesyncd systemd-resolved unattended-upgrades rsyslog".split()
LOGS = "syslog auth.log kern.log dpkg.log apt/history.log unattended-upgrades/unattended-upgrades.log".split()

TOPICS = {
    "disk": ["du -sh * | sort -h | tail -{n}", "du -xh / --max-depth={d} 2>/dev/null | sort -h | tail -{n}",
             "sudo du -sh /var/log", "df -i", "lsblk", "df -h /", "sudo journalctl --vacuum-size={h}M",
             "find / -xdev -size +{h}M 2>/dev/null", "ncdu /var", "mount | grep ext4", "df -hT"],
    "logs": ["sudo tail -n {h} /var/log/{log}", "sudo tail -f /var/log/{log}",
             "sudo grep -i {word} /var/log/{log}", "sudo grep -c {word} /var/log/{log}",
             "journalctl -u {unit} -n {h}", "journalctl -u {unit} --since '{n} hours ago'",
             "journalctl -p err -b", "sudo less /var/log/{log}", "journalctl -xe", "dmesg -T | tail -{n}",
             "last -n {n}", "sudo zgrep {word} /var/log/{log}.2.gz"],
    "packages": ["sudo apt update", "sudo apt upgrade -y", "sudo apt install {package}",
                 "sudo apt install -y {package} {package2}", "apt list --upgradable", "apt policy {package}",
                 "sudo apt autoremove", "dpkg -l | grep {package}", "dpkg -L {package}", "apt show {package}",
                 "sudo apt-get install {package}", "cat /var/run/reboot-required"],
    "services": ["systemctl status {unit}", "sudo systemctl restart {unit}", "systemctl list-timers",
                 "systemctl --failed", "systemctl cat {unit}", "sudo systemctl daemon-reload",
                 "systemctl is-enabled {unit}", "systemctl status {unit} --no-pager", "systemd-analyze blame"],
    "files": ["vim {file}", "less {file}", "nano {file}", "cat {file}", "wc -l {file}", "ls -lt {folder}",
              "cp {file} {file}.bak", "grep -n {word} {file}", "head -n {n} {file}", "cd {folder}",
              "ls {folder}", "grep -rn {word} {folder}", "diff {file} {file2}", "stat {file}",
              "tail -n {n} {file}", "file {file}", "md5sum {file}", "tar czf /tmp/{word}{n}.tgz {folder}"],
    "network": ["ip a", "ip r", "ss -tlnp", "sudo ss -tulpn", "resolvectl status", "ping -c {d} {ip}",
                "ip -br a", "nc -zv {ip} 22", "mtr -rwc {n} {ip}", "cat /etc/resolv.conf",
                "sudo ufw status verbose", "ss -s", "cat /etc/hosts", "ip neigh"],
    "load": ["top", "htop", "uptime", "free -m", "free -h", "vmstat {d} {n}", "ps aux --sort=-%mem | head -{n}",
             "ps aux --sort=-%cpu | head -{n}", "ps -ef | grep {word}", "ps faux | less", "w", "iostat -x {d}"],
    "people": ["who", "id", "groups", "sudo -l", "sudo -i", "getent passwd | tail -{n}", "last | head -{n}",
               "sudo cat /etc/ssh/sshd_config", "sudo vim /etc/ssh/sshd_config", "passwd", "lastlog | head -{n}",
               "sudo visudo -c", "umask"],
    "jobs": ["crontab -l", "crontab -e", "sudo crontab -l", "ls /etc/cron.d", "ls -l /etc/cron.daily",
             "date", "timedatectl", "tmux ls", "tmux a", "tmux new -s {word}", "screen -ls",
             "watch -n {n} uptime", "atq"],
    "scripts": ["python3 -V", "python3 -m http.server {port} --bind 127.0.0.1", "which {package}",
                "python3 -c 'import sys; print(sys.path)'", "env | sort", "echo $PATH", "source ~/.bashrc",
                "vim ~/.bashrc", "alias", "chmod +x /tmp/{word}{n}.sh", "bash -x /tmp/{word}{n}.sh",
                "vim /tmp/{word}{n}.sh", "export EDITOR=vim", "tail ~/.profile"],
}
SERVICE = ["systemctl status {name}", "sudo systemctl restart {name}", "sudo systemctl reload {name}",
           "journalctl -u {name} -n {h}", "sudo ss -tlnp | grep {name_port}", "pgrep -a {name}",
           "journalctl -u {name} --since today"]
REMOTE = ["ssh {to}", "ssh {to}", "ssh {to}", "ssh {to} uptime", "ssh {to} 'df -h /'", "ssh -v {to}",
          "ssh {to} hostname", "ssh {to} 'sudo tail -n {h} /var/log/{log}'", "ssh {to} w",
          "scp {file} {to}:", "scp {file} {to}:/tmp/", "scp {to}:/tmp/{word}{n}.log .",
          "rsync -av {folder}/ {to}:{folder}/", "rsync -avn {folder}/ {to}:{folder}/", "sftp {to}",
          "ssh {to} 'systemctl --failed'", "ssh {to} last"]
IDLE = ["ls", "ls -la", "exit", "clear", "ll", "cd", "cd ..", "pwd", "cd -", "history", "ls -lah",
        "ls -ltr", "history | tail -{h}", "cd /etc", "cd /var/log", "cd /tmp", "history | grep ssh"]


def _typo(rng, line):
    at = rng.randrange(1, max(2, min(len(line) - 1, 8)))
    return line[:at - 1] + line[at:at + 1] + line[at - 1:at] + line[at + 1:]


def history(rng, places: list[str], files: list[str], home: str, services: list[tuple[str, int]]) -> str:
    """places: how this person names the hosts they go to (a name, or user@address)."""
    short = [f.replace(home, "~", 1) for f in files if f.startswith(home + "/")]
    folders = sorted({f.rsplit("/", 1)[0] for f in short} - {"~"}) or ["/etc"]
    short = short or ["/etc/hosts", "/etc/fstab"]

    def fill(template, **more):
        package, package2 = rng.sample(PACKAGES, 2)
        return template.format(**{
            "n": rng.randrange(2, 41), "d": rng.randrange(1, 6), "h": rng.randrange(3, 60) * 10,
            "word": rng.choice(WORDS), "package": package, "package2": package2, "unit": rng.choice(UNITS),
            "log": rng.choice(LOGS), "file": rng.choice(short), "file2": rng.choice(short),
            "folder": rng.choice(folders), "port": rng.randrange(8000, 9999),
            "ip": rng.choice(places).rpartition("@")[2]} | more) if places else ""

    topics = rng.sample(sorted(TOPICS), rng.randrange(2, 5))
    habits = [t for topic in topics for t in rng.sample(TOPICS[topic], rng.randrange(3, 7))]
    for name, port in services:
        if name != "sshd":
            habits += [(t.replace("{name_port}", str(port)).replace("{name}", name))
                       for t in rng.sample(SERVICE, 3)]
    idle = rng.sample(IDLE, rng.randrange(2, 5))
    length = int(min(400, max(12, rng.lognormvariate(3.7, 0.7))))
    lines = []
    while len(lines) < length:
        kind = rng.random()
        line = (rng.choice(idle) if kind < 0.2 else rng.choice(habits))
        line = fill(line)
        if kind > 0.97:
            lines.append(_typo(rng, line))
        lines += [line] * (2 if rng.random() < 0.06 else 1)
    ways = rng.sample(REMOTE, rng.randrange(2, 5))
    for place in places:
        visits = ["ssh " + place] + [fill(rng.choice(ways), to=place) for _ in range(rng.randrange(0, 5))]
        for line in visits:
            lines.insert(rng.randrange(len(lines) + 1), line)
    return "\n".join(lines) + "\n"
