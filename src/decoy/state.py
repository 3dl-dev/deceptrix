"""State a decoy must keep between sessions, so a second visit agrees with the first.

A low-interaction shell that forgets is a tell: write a file, reconnect, and on a real host it
is still there. Each host gets a FileSystem overlay on top of the (content-free) world files,
and model answers are cached per host and command so a repeated probe returns instantly and
identically. The state lives once in the gateway and is shared by every session on every host,
kept apart only by host id -- one attacker never sees another's writes.
"""


def _child(prefix: str, path: str):
    """The immediate child name of `prefix` on the way to `path`, or None if `path` is elsewhere."""
    if not path.startswith(prefix):
        return None
    return path[len(prefix):].split("/")[0] or None


class FileSystem:
    """One host's writable overlay over its world files (which carry paths but no content)."""

    def __init__(self, world, host, contents=None):
        self.world = {f.path for f in world.files if f.host_id == host.id}
        contents = contents or {}          # a name ending in / is a folder
        self.writes: dict[str, str] = {p: t for p, t in contents.items() if not p.endswith("/")}  # files whose text is known
        self.dirs: set[str] = {p.rstrip("/") for p in contents if p.endswith("/")}  # and those made through the shell
        self.deleted: set[str] = set()     # tombstones for things removed through the shell
        self.times: dict = {}              # when a visitor last changed something

    def is_world_file(self, path):
        return path in self.world and path not in self.deleted

    def exists(self, path):
        if path in self.deleted:
            return False
        if path in self.writes or path in self.dirs or path in self.world:
            return True
        folder = path.rstrip("/") + "/"
        return any(p.startswith(folder) for p in self.world | self.writes.keys() | self.dirs)

    def read(self, path):
        """The file's contents if the shell wrote them, else None (unknown or content-free)."""
        if path in self.deleted:
            return None
        return self.writes.get(path)

    def write(self, path, text, append):
        self.deleted.discard(path)
        self.writes[path] = (self.writes.get(path, "") + text) if append else text

    def make_dir(self, path):
        self.deleted.discard(path)
        self.dirs.add(path)

    def touch(self, path):
        self.deleted.discard(path)
        if path not in self.writes and path not in self.world:
            self.writes[path] = ""

    def remove(self, path):
        existed = self.exists(path)
        self.writes.pop(path, None)
        self.dirs.discard(path)
        if path in self.world:
            self.deleted.add(path)
        return existed

    def names(self, folder, world_names):
        """Immediate child names in `folder`: the world's, plus overlay adds, less removals."""
        prefix = folder.rstrip("/") + "/"
        names = set(world_names)
        for path in self.writes.keys() | self.dirs:
            child = _child(prefix, path)
            if child:
                names.add(child)
        for path in self.deleted:
            child = _child(prefix, path)
            if child and prefix + child == path:
                names.discard(child)
        return names


class DecoyState:
    """Everything the whole gateway must remember: one overlay per host, one answer cache."""

    def __init__(self, world, contents=None, key: bytes = b""):
        """contents, if given, maps a host to {path: text} already on its disk. key: the install's
        secret, without which nobody can work out what a decoy will say."""
        self.key = key
        self.keys: dict[str, list[str]] = {}         # host id -> public keys that open it
        self.links: dict[str, tuple[str, int]] = {}  # address -> (hardware address, prefix length)
        self.world = world
        self.contents = contents
        self._filesystems: dict[str, FileSystem] = {}
        self.cache: dict[tuple[str, str], str] = {}

    def filesystem(self, host, world=None) -> FileSystem:
        if host.id not in self._filesystems:
            self._filesystems[host.id] = FileSystem(
                world or self.world, host, self.contents(host) if self.contents else None)
        return self._filesystems[host.id]
