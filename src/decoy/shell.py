"""What a decoy says once someone is inside. Common commands come from the world map and a
small set of deterministic system facts; anything typed that writes or reads a file goes
through the host's overlay so it persists; anything else goes to a model given only this
host's facts, with its answer cached per command so a repeat probe is instant and identical."""
import shlex

from . import system


def facts(world, host, user) -> str:
    services = ", ".join(f"{s.name} {s.version} on {s.port}"
                         for s in world.services if s.host_id == host.id)
    files = "\n".join(f.path for f in world.files if f.host_id == host.id)
    users = ", ".join(a.username for a in world.accounts if a.host_id == host.id)
    return (f"hostname: {host.hostname}\nos: {host.os}\nlogged in as: {user}\n"
            f"installed: {host.created_at.date()}\ntoday: {world.as_of.date()}\n"
            f"accounts: {users}\nservices: {services}\nfiles:\n{files}\n")


def _abs(target, home):
    target = target.replace("~", home, 1)
    return target if target.startswith("/") else f"{home}/{target}"


def _names(world, host, folder, fs=None):
    prefix = folder.rstrip("/") + "/"
    world_names = {f.path[len(prefix):].split("/")[0]
                   for f in world.files if f.host_id == host.id and f.path.startswith(prefix)}
    return fs.names(folder, world_names) if fs is not None else world_names


def _listing(world, host, folder, fs=None, hidden=False):
    names = {n for n in _names(world, host, folder, fs) if hidden or not n.startswith(".")}
    return "  ".join(sorted(names)) + "\n" if names else ""


def _stat(world, host, path, fs):
    inside = [f for f in world.files if f.host_id == host.id
              and (f.path == path or f.path.startswith(path + "/"))]
    overlay = [p for p in (fs.writes.keys() | fs.dirs)
               if p == path or p.startswith(path + "/")] if fs else []
    is_dir = (any(f.path != path for f in inside) or any(p != path for p in overlay)
              or (fs is not None and path in fs.dirs))
    times = [f.modified_at for f in inside]
    return is_dir, (max(times) if times else world.as_of)


def _mode(folder, name, is_dir):
    """ssh refuses to work, and a shell to save its history, with looser modes than these."""
    if name == ".ssh":
        return "drwx------"
    if is_dir:
        return "drwxrwxr-x"
    if name == ".bash_history" or (folder.endswith("/.ssh") and not name.endswith(".pub")):
        return "-rw-------"
    return "-rw-r--r--" if folder.endswith("/.ssh") else "-rw-rw-r--"


def _long_listing(world, host, user, folder, hidden, fs=None):
    stamp = host.created_at.strftime("%b %e  %Y")
    here = "drwx------" if folder.endswith("/.ssh") else "drwxr-x---"
    above = ("drwxr-x---", user) if folder.endswith("/.ssh") else ("drwxr-xr-x", "root")
    entries = [(here, user, 4096, ".", stamp), (*above, 4096, "..", stamp)] if hidden else []
    for name in sorted(_names(world, host, folder, fs)):
        if name.startswith(".") and not hidden:
            continue
        is_dir, when = _stat(world, host, f"{folder}/{name}", fs)
        text = fs.read(f"{folder}/{name}") if fs is not None else None
        entries.append((_mode(folder, name, is_dir), user, 4096 if text is None else len(text.encode()),
                        name, when.strftime("%b %e  %Y")))
    rows = [f"{mode} 1 {owner} {owner} {size} {when} {name}\n"
            for mode, owner, size, name, when in entries]
    return f"total {4 * len(rows)}\n" + "".join(rows)


def _redirect(command, home, fs):
    """`echo text > path` / `>> path`: write through the overlay, print nothing. None if not that."""
    append = ">>" in command
    left, _, right = command.partition(">>" if append else ">")
    content = left[len("echo"):].strip()
    try:
        text = (" ".join(shlex.split(content)) + "\n") if content else "\n"
        target = shlex.split(right)
    except ValueError:
        return None
    if len(target) != 1:
        return None
    fs.write(_abs(target[0], home), text, append)
    return ""


def respond(world, host, user, command, model, state=None) -> str:
    try:
        words = shlex.split(command)
    except ValueError:
        words = command.split()
    if not words:
        return ""
    home = "/root" if user == "root" else f"/home/{user}"
    fs = state.filesystem(host, world) if state is not None else None
    name, rest = words[0], [w for w in words[1:] if not w.startswith("-")]

    if name == "hostname" and len(words) == 1:
        return host.hostname + "\n"
    if name == "whoami":
        return user + "\n"
    if name == "pwd":
        return home + "\n"
    if name == "uname":
        return system.uname(host, words[1:])
    if name == "id" and not rest:
        return system.id_line(world, host, user, words[1:])
    if state is not None:       # before the answer cache: uptime must keep moving
        answer = system.status(world, host, words, state.key)
        if answer is not None:
            return answer
    if name == "cat" and rest == ["/etc/os-release"]:
        return system.os_release(host)
    if name == "cat" and rest == ["/etc/lsb-release"]:
        return system.lsb_release(host)

    if name == "echo" and ">" in command and not any(c in command for c in "$`|;&") and fs is not None:
        written = _redirect(command, home, fs)
        if written is not None:
            return written
    if name == "echo" and not any(c in command for c in "$`|>;&"):
        return " ".join(words[1:]) + "\n"

    if name == "ls" and words[1:2] in (["-la"], ["-al"], ["-l"]) and len(words) <= 3:
        folder = _abs(rest[0] if rest else home, home).rstrip("/")
        if not rest or _names(world, host, folder, fs):
            return _long_listing(world, host, user, folder, "a" in words[1], fs)
    if name == "ls" and len(words) <= 3:
        folder = _abs(rest[0] if rest else home, home)
        listing = _listing(world, host, folder, fs, hidden=any(
            w.startswith("-") and "a" in w.lower() for w in words[1:]))
        if listing or not rest:
            return listing

    if fs is not None and name in ("rm", "mkdir", "touch") and rest:
        for target in rest:
            path = _abs(target, home)
            (fs.remove if name == "rm" else fs.make_dir if name == "mkdir" else fs.touch)(path)
        return ""
    if fs is not None and name == "cat" and len(rest) == 1:
        path = _abs(rest[0], home)
        content = fs.read(path)
        if content is not None:
            return content
        if not fs.exists(path):
            return f"cat: {rest[0]}: No such file or directory\n"
        if not fs.is_world_file(path):
            return f"cat: {rest[0]}: Is a directory\n"
        if not model:                      # a real file whose content we never collected
            return ""

    if model:
        key = (host.id, command)
        if state is not None and key in state.cache:
            return state.cache[key]
        answer = model(facts(world, host, user), command)
        if state is not None:
            state.cache[key] = answer
        return answer
    return f"-bash: {name}: command not found\n"
