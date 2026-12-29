import asyncio

import asyncssh
import pytest
from test_generate import DEV

from decoy.shell import respond
from decoy.ssh import host_keys, listen
from world.generate import Generator

WORLD = Generator(DEV, b"secret").world(range(3))
H1, H2 = WORLD.hosts[0], WORLD.hosts[1]


def fingerprints(keys):
    return [k.get_fingerprint() for k in keys]


def test_each_decoy_has_its_own_stable_host_keys():
    assert fingerprints(host_keys(b"k", "h1")) == fingerprints(host_keys(b"k", "h1"))
    assert not set(fingerprints(host_keys(b"k", "h1"))) & set(fingerprints(host_keys(b"k", "h2")))
    assert {k.get_algorithm() for k in host_keys(b"k", "h1")} == {
        "ssh-ed25519", "ecdsa-sha2-nistp256"}


def test_the_shell_answers_from_the_world_and_asks_the_model_for_the_rest():
    user = next(a for a in WORLD.accounts if a.host_id == H1.id)
    assert respond(WORLD, H1, user.username, "hostname", None) == H1.hostname + "\n"
    assert respond(WORLD, H1, user.username, "whoami", None) == user.username + "\n"
    mine = [f for f in WORLD.files if f.host_id == H1.id]
    folder = mine[0].path.rsplit("/", 1)[0]
    assert mine[0].path.rsplit("/", 1)[1] in respond(
        WORLD, H1, user.username, f"ls {folder}", None)
    asked = []
    out = respond(WORLD, H1, user.username, "docker ps",
                  lambda facts, command: asked.append((facts, command)) or "CONTAINER ID\n")
    assert out == "CONTAINER ID\n" and asked[0][1] == "docker ps"
    assert H1.hostname in asked[0][0] and H2.hostname not in asked[0][0]
    assert respond(WORLD, H1, user.username, "docker ps", None) == "-bash: docker: command not found\n"


async def session(planted, model_factory=None):
    seen = []
    server = await listen(WORLD, H1, "127.0.2.1", 0, b"k", planted, seen.append, model_factory)
    port = server.sockets[0].getsockname()[1]
    return server, port, seen


def test_a_stranger_is_refused_like_on_the_real_servers_and_reported():
    async def scenario():
        server, port, seen = await session(planted=[])
        with pytest.raises(asyncssh.PermissionDenied):
            await asyncssh.connect("127.0.2.1", port, username="root", known_hosts=None,
                                   client_keys=[asyncssh.generate_private_key("ssh-ed25519")],
                                   password="letmein")
        server.close()
        return seen

    seen = asyncio.run(scenario())
    assert seen[0]["event"] == "connect"
    assert any(e["event"] == "key-offered" and e["user"] == "root" for e in seen)
    assert not any("password" in str(e) for e in seen)  # never asked for


def test_each_ssh_session_gets_its_own_model_history():
    calls = []

    def model_factory():
        seen_here = []
        calls.append(seen_here)

        def model(facts, command):
            seen_here.append(command)
            return f"reply to {command} after {len(seen_here) - 1} earlier\n"
        return model

    key = asyncssh.generate_private_key("ssh-ed25519")

    async def scenario():
        server, port, seen = await session([key.export_public_key().decode()], model_factory)
        user = next(a.username for a in WORLD.accounts if a.host_id == H1.id)
        outs = []
        for _ in range(2):
            async with asyncssh.connect("127.0.2.1", port, username=user, known_hosts=None,
                                        client_keys=[key]) as connection:
                outs.append((await connection.run("docker ps")).stdout)
        server.close()
        return outs

    outs = asyncio.run(scenario())
    assert outs == ["reply to docker ps after 0 earlier\n"] * 2  # a fresh history each time
    assert len(calls) == 2  # one model built per connection, not shared


def test_a_planted_key_opens_a_shell_and_every_command_is_kept():
    key = asyncssh.generate_private_key("ssh-ed25519")

    async def scenario():
        server, port, seen = await session(planted=[key.export_public_key().decode()])
        user = next(a.username for a in WORLD.accounts if a.host_id == H1.id)
        async with asyncssh.connect("127.0.2.1", port, username=user, known_hosts=None,
                                    client_keys=[key]) as connection:
            banner = connection.get_extra_info("server_version")
            done = await connection.run("hostname")
        server.close()
        return banner, done.stdout, seen

    banner, out, seen = asyncio.run(scenario())
    assert banner.startswith("SSH-2.0-OpenSSH_9.6p1")
    assert out == H1.hostname + "\n"
    assert any(e["event"] == "command" and e["command"] == "hostname" for e in seen)


async def offered(address, port):
    """The algorithm lists a server announces, read off the wire."""
    reader, writer = await asyncio.open_connection(address, port)
    writer.write(b"SSH-2.0-OpenSSH_9.6p1\r\n")
    await reader.readline()
    length = int.from_bytes(await reader.readexactly(4), "big")
    packet = await reader.readexactly(length)
    writer.close()
    at, lists = 1 + 1 + 16, []  # padding length, message type, cookie
    for _ in range(10):
        size = int.from_bytes(packet[at:at + 4], "big")
        lists.append(packet[at + 4:at + 4 + size].decode().split(","))
        at += 4 + size
    return lists


def handshake():
    async def scenario():
        server = await listen(WORLD, H1, "127.0.2.1", 0, b"k", [], lambda e: None, None,
                              extra_keys=[asyncssh.generate_private_key(
                                  "ssh-rsa", key_size=2048).export_private_key().decode()])
        lists = await offered("127.0.2.1", server.sockets[0].getsockname()[1])
        server.close()
        return lists

    return asyncio.run(scenario())


def test_host_key_algorithms_match_openssh_9_6_on_ubuntu():
    assert handshake()[1] == [
        "rsa-sha2-512", "rsa-sha2-256", "ecdsa-sha2-nistp256", "ssh-ed25519"]


def test_key_exchange_leads_with_the_same_algorithm_as_openssh_9_6():
    assert handshake()[0][0] == "sntrup761x25519-sha512@openssh.com"


def test_echo_and_long_listing_never_reach_the_model():
    user = next(a.username for a in WORLD.accounts if a.host_id == H1.id)

    def model(facts, command):
        raise AssertionError("asked the model")

    assert respond(WORLD, H1, user, "echo are you a honeypot?", model) == "are you a honeypot?\n"
    out = respond(WORLD, H1, "root", "ls -la", model)
    assert out.startswith("total ") and " .\n" in out and " ..\n" in out


def test_the_model_is_given_the_dates_it_would_otherwise_invent():
    from decoy.shell import facts
    text = facts(WORLD, H1, "root")
    assert f"installed: {H1.created_at.date()}" in text
    assert f"today: {WORLD.as_of.date()}" in text


def test_phony_shell_model_defaults_to_a_local_address_and_is_overridable():
    import importlib
    import os
    import decoy.phony as phony
    saved = os.environ.pop("DECEPTRIX_SHELL_MODEL_URL", None)
    try:
        importlib.reload(phony)
        # A decoy must default to a local model it cannot leak through, never an outside network.
        assert phony.URL.startswith("http://localhost")
        os.environ["DECEPTRIX_SHELL_MODEL_URL"] = "http://model.example.internal:8001/v1/chat/completions"
        importlib.reload(phony)
        assert phony.URL == "http://model.example.internal:8001/v1/chat/completions"
    finally:
        if saved is None:
            os.environ.pop("DECEPTRIX_SHELL_MODEL_URL", None)
        else:
            os.environ["DECEPTRIX_SHELL_MODEL_URL"] = saved
        importlib.reload(phony)


def test_a_conversational_reply_is_rejected_like_any_other_out_of_character_text():
    from decoy.phony import Phony
    assert Phony(lambda m: "Got it. Thanks!")("f", "docker ps") == \
        "-bash: docker: command not found\n"
    assert Phony(lambda m: "Sure, here you go:\nCONTAINER ID")("f", "docker ps") == \
        "-bash: docker: command not found\n"
