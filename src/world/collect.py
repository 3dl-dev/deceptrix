"""Read-only inventory of one Linux machine, printed as JSON.

Standalone and stdlib only, so it can be piped to `python3 -` on a target.
Records names, dates and versions. Never file contents or key material.
"""
import json
import re
import subprocess
import sys
import time
from datetime import datetime
from pathlib import Path

MAX_FILES_PER_ACCOUNT = 200
SKIP_DIRS = {"node_modules", "__pycache__", "venv"}


def _run(args):
    try:
        return subprocess.run(args, capture_output=True, text=True, timeout=30).stdout
    except (OSError, subprocess.TimeoutExpired):
        return ""


def _times(root, paths, run):
    """path -> (created, modified). Filesystems without birth times report 0."""
    out = {}
    for i in range(0, len(paths), 100):
        for line in run(["stat", "-c", "%W %Y %n", "--", *map(str, paths[i:i + 100])]).splitlines():
            born, modified, name = line.split(" ", 2)
            out[name] = (int(born) or int(modified), int(modified))
    return out


def _walk(directory, depth=4):
    try:
        entries = sorted(directory.iterdir())
    except OSError:
        return
    for entry in entries:
        # Hidden entries are skipped: that is where the secrets live.
        if entry.name.startswith(".") or entry.name in SKIP_DIRS or entry.is_symlink():
            continue
        if entry.is_file():
            yield entry
        elif entry.is_dir() and depth > 1:
            yield from _walk(entry, depth - 1)


def _read(path):
    try:
        return path.read_text(errors="replace")
    except OSError:
        return ""


def collect(root=Path("/"), run=_run):
    root = Path(root)
    release = dict(line.split("=", 1) for line in _read(root / "etc/os-release").splitlines()
                   if "=" in line)
    markers = [p for p in (root, root / "etc/machine-id", root / "etc/hostname") if p.exists()]
    created = min(born for born, _ in _times(root, markers, run).values())

    accounts, files, keys = [], [], []
    for line in _read(root / "etc/passwd").splitlines():
        parts = line.split(":")
        if len(parts) < 7 or not (int(parts[2]) == 0 or 1000 <= int(parts[2]) < 65534):
            continue
        username, home = parts[0], root / parts[5].lstrip("/")
        home_times = _times(root, [home], run) if home.exists() else {}
        accounts.append({"username": username,
                         "created_at": home_times.get(str(home), (created,))[0]})

        found = list(_walk(home))
        stamped = _times(root, found, run)
        newest = sorted(stamped, key=lambda p: (-stamped[p][1], p))[:MAX_FILES_PER_ACCOUNT]
        files += [{"path": "/" + str(Path(p).relative_to(root)), "owner": username,
                   "created_at": stamped[p][0], "modified_at": stamped[p][1]} for p in newest]

        authorized = home / ".ssh/authorized_keys"
        count = sum(1 for k in _read(authorized).splitlines()
                    if k.strip() and not k.startswith("#"))
        if count:
            keys.append({"username": username, "count": count,
                         "modified_at": _times(root, [authorized], run)[str(authorized)][1]})

    services = {}
    for line in run(["ss", "-Htlnp"]).splitlines():
        columns = line.split()
        address, _, port = columns[3].rpartition(":")
        names = re.findall(r'\("([^"]+)",pid=', line) or re.findall(r'\(\("([^"]+)"', line)
        if address.startswith("127.") or address == "[::1]" or not names:
            continue
        # With socket activation systemd holds the port on the service's behalf.
        name = next((n for n in names if n != "systemd"), names[0])
        if name == "systemd" and port == "22":
            name = "sshd"
        package = {"sshd": "openssh-server"}.get(name, name)
        version = run(["dpkg-query", "-W", "-f", "${Package} ${Version}\n", package]).split()
        listing = root / f"var/lib/dpkg/info/{package}.list"
        # The package list's mtime is the last install or upgrade.
        stamp = _times(root, [listing], run).get(str(listing), (created, created))
        services.setdefault(int(port), {
            "name": name, "port": int(port),
            "version": version[1] if len(version) > 1 else "",
            "installed_at": stamp[1]})

    logins = []
    usernames_seen = run(["last", "-w", "--time-format", "iso"]).splitlines()
    for line in usernames_seen:
        stamp = re.search(r"\d{4}-\d\d-\d\dT[\d:]+[+-]\d\d:\d\d", line)
        if stamp and not line.startswith(("reboot", "wtmp", "shutdown")):
            logins.append({"username": line.split()[0],
                           "at": int(datetime.fromisoformat(stamp.group()).timestamp())})

    return {
        "hostname": _read(root / "etc/hostname").strip(),
        "os": f"{release.get('ID', 'linux')}-{release.get('VERSION_ID', '')}".replace('"', ""),
        "kernel": run(["uname", "-r"]).strip(),
        "kernel_build": run(["uname", "-v"]).strip(),
        "created_at": created,
        "collected_at": int(time.time()),
        "accounts": accounts,
        "services": sorted(services.values(), key=lambda s: s["port"]),
        "files": files,
        "logins": logins,
        "authorized_keys": keys,
    }


if __name__ == "__main__":
    json.dump(collect(), sys.stdout)
