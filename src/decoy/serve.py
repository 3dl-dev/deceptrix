"""Runs the gateway: python3 -m decoy.serve <config directory> <alert log>."""
import asyncio
import json
import socket
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from functools import partial
from pathlib import Path

from world.model import from_json

from .alarm import Alarm
from .gateway import Gateway
from .maze import Maze
from .phony import Phony
from .ssh import listen
from .state import DecoyState


def ports(world) -> list[int]:
    return sorted({s.port for s in world.services})


def banner_ports(world) -> list[int]:
    """Ports answered by the simple banner server; SSH has a real server of its own."""
    return sorted({s.port for s in world.services if s.name != "sshd"})


AGENT = "/var/ossec/queue/sockets/queue"


def alert_writer(path, agent=AGENT):
    """Alerts go to the local Wazuh agent's own socket, which it reads at once, and to a file, which
    it looks at every 2 seconds: the file is the record, and the way through if the socket fails."""
    # Before the first alert: an agent that discovers the file later starts at its end.
    open(path, "a").close()

    def write(alert):
        text = json.dumps({"srcip": alert["source"], "decoy_alert": alert})
        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as line:
                line.setblocking(False)
                line.sendto(f"1:{path}:{text}".encode(), str(agent))
        except OSError:
            pass            # no agent, or a busy one: the file still reaches it
        with open(path, "a") as log:
            log.write(text + "\n")

    return write


def touch_writer(path):
    def write(touch):
        with open(path, "a") as log:
            log.write(json.dumps(touch) + "\n")

    return write


def model_factory(config):
    """None unless phony.json in the config directory says true. Off by default: the model
    takes 1-10 seconds per reply, which would itself give a decoy away if every one used it."""
    flag = config / "phony.json"
    if not flag.exists() or not json.loads(flag.read_text()):
        return None
    return Phony


def build_maze(config, world, addresses):
    """None unless maze.json asks for one: true for the usual kind, or {"entries", "deep"}."""
    flag = config / "maze.json"
    wanted = json.loads(flag.read_text()) if flag.exists() else False
    if not wanted:
        return None
    secret = bytes.fromhex((config / "hostkey.secret").read_text())
    return Maze(world, addresses, secret, **(wanted if isinstance(wanted, dict) else {}))


def links() -> dict[str, tuple[str, int]]:
    """{address: (hardware address, prefix length)} of the decoys' network cards, as neighbours see them."""
    cards = json.loads(subprocess.run(["ip", "-j", "addr"], capture_output=True, text=True, check=True).stdout)
    return {a["local"]: (card["address"], a["prefixlen"]) for card in cards for a in card["addr_info"]
            if a["family"] == "inet" and "address" in card}


async def listen_ssh(world, addresses, config, alarm, record, state, maze=None):
    secret = bytes.fromhex((config / "hostkey.secret").read_text())
    planted = json.loads((config / "planted.json").read_text())
    rsa = json.loads((config / "rsa.json").read_text())
    model = model_factory(config)
    hosts = {h.id: h for h in world.hosts}
    with_ssh = {s.host_id: s.port for s in world.services if s.name == "sshd"}
    for address, host_id in addresses.items():
        if host_id not in with_ssh:
            continue
        host, port = hosts[host_id], with_ssh[host_id]

        def report(event, host=host, port=port):
            if event["event"] == "connect":
                alarm.touch(event["source"], host.id, host.hostname, port)
            if event["event"] == "login":
                alarm.login(event["source"], host.hostname, event["user"])
            record(event | {"decoy": host.hostname,
                            "at": datetime.now(timezone.utc).isoformat()})

        await listen(world, host, address, port, secret,
                     planted + (maze.accepted(host_id) if maze else []), report, model,
                     extra_keys=[rsa[host_id]], state=state, maze=maze, hold=alarm.hold)


async def run(config: Path, log: Path):
    world = from_json((config / "world.json").read_text())
    addresses = json.loads((config / "addresses.json").read_text())
    approved = set(json.loads((config / "approved.json").read_text()))
    alarm = Alarm(alert_writer(log), approved, record=touch_writer(log.with_name("touches.json")))
    recorded = config / "replies.json"
    gateway = Gateway(world, addresses, alarm, json.loads(recorded.read_text()) if recorded.exists() else {})
    # Visitors' commands may wait (a sleep, a hop, a model); a few must not use up every thread.
    asyncio.get_running_loop().set_default_executor(ThreadPoolExecutor(128))
    maze = build_maze(config, world, addresses)
    state = DecoyState(world, maze.files if maze else None,
                       bytes.fromhex((config / "hostkey.secret").read_text()))
    state.links = links()
    for port in banner_ports(world):
        await asyncio.start_server(partial(gateway.serve, port=port), "0.0.0.0", port)
    await listen_ssh(world, addresses, config, alarm,
                     touch_writer(log.with_name("sessions.json")), state, maze)
    await asyncio.Event().wait()


if __name__ == "__main__":
    asyncio.run(run(Path(sys.argv[1]), Path(sys.argv[2])))
