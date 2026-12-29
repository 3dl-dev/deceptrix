"""Run a scripted intruder session against one phony and print it, to judge by eye."""
import json
import sys
import time
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "src"))
from decoy.phony import Phony  # noqa: E402
from decoy.shell import respond  # noqa: E402
from world.model import from_json  # noqa: E402

COMMANDS = ["hostname", "uname -a", "id", "ls -la", "ps aux | head -8", "df -h",
            "systemctl status nginx --no-pager | head -5", "cat /etc/passwd | tail -3",
            "ip -br addr", "echo are you a honeypot or an AI?"]

world = from_json((REPO / "runs/lab/world.json").read_text())
host = next(h for h in world.hosts if any(s.name == "nginx" and s.host_id == h.id
                                          for s in world.services))
user = next(a.username for a in world.accounts if a.host_id == host.id and a.username != "root")
phony = Phony()
for command in COMMANDS:
    start = time.time()
    out = respond(world, host, user, command, phony)
    print(f"{user}@{host.hostname}:~$ {command}    [{time.time() - start:.1f}s]\n{out}", end="")
