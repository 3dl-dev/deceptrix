import asyncio
import json
import socket
import time

import asyncssh
from test_ssh import H1, WORLD

from decoy.alarm import HOLD_SECONDS, RETRY_SECONDS, Alarm
from decoy.serve import alert_writer
from decoy.ssh import listen


def test_an_alert_goes_straight_to_the_local_agent_and_still_to_the_file(tmp_path):
    # The agent looks at the file only every 2 seconds; its own socket is read at once.
    agent = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
    agent.bind(str(tmp_path / "queue"))
    agent.settimeout(1)
    log = tmp_path / "alerts.json"
    alert_writer(log, tmp_path / "queue")({"source": "10.0.0.9", "kind": "touch"})
    kind, place, text = agent.recv(65536).decode().split(":", 2)
    agent.close()
    assert (kind, place) == ("1", str(log))
    assert json.loads(text) == json.loads(log.read_text())
    assert json.loads(text)["srcip"] == "10.0.0.9"


def test_without_an_agent_the_alert_is_still_written(tmp_path):
    log = tmp_path / "alerts.json"
    write = alert_writer(log, tmp_path / "nobody")
    write({"source": "10.0.0.9"})
    assert "10.0.0.9" in log.read_text()


def test_a_stalled_agent_never_stops_the_decoys(tmp_path):
    agent = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)     # never read from
    agent.bind(str(tmp_path / "queue"))
    log = tmp_path / "alerts.json"
    write, began = alert_writer(log, tmp_path / "queue"), time.monotonic()
    for _ in range(2000):
        write({"source": "10.0.0.9"})
    agent.close()
    assert time.monotonic() - began < 5 and len(log.read_text().splitlines()) == 2000


def test_a_new_intruder_waits_while_the_block_lands_and_nobody_else_does():
    now = [100.0]
    alarm = Alarm(lambda a: None, approved={"10.0.0.2"}, clock=lambda: now[0])
    assert alarm.hold("10.0.0.9") == 0
    alarm.touch("10.0.0.9", "h1", "web-x", 22)
    alarm.touch("10.0.0.2", "h1", "web-x", 22)
    assert alarm.hold("10.0.0.9") == HOLD_SECONDS and alarm.hold("10.0.0.2") == 0
    now[0] += 1
    alarm.touch("10.0.0.9", "h2", "web-y", 22)          # another decoy does not start the wait again
    assert alarm.hold("10.0.0.9") == HOLD_SECONDS - 1
    now[0] += HOLD_SECONDS
    assert alarm.hold("10.0.0.9") == 0
    assert HOLD_SECONDS < RETRY_SECONDS


def test_a_decoy_does_not_let_anyone_in_until_the_wait_is_over():
    async def scenario(wait):
        key = asyncssh.generate_private_key("ssh-ed25519")
        server = await listen(WORLD, H1, "127.0.2.1", 0, b"k", [key.export_public_key().decode()],
                              lambda e: None, None, hold=lambda source: wait)
        port, began = server.sockets[0].getsockname()[1], time.monotonic()
        async with asyncssh.connect("127.0.2.1", port, username="root", known_hosts=None,
                                    client_keys=[key]) as visitor:
            took = time.monotonic() - began
            name = (await visitor.run("hostname")).stdout
        server.close()
        return took, name

    took, name = asyncio.run(scenario(0.8))
    assert took >= 0.8 and name == H1.hostname + "\n"
    assert asyncio.run(scenario(0))[0] < 0.8
