import asyncio

from test_generate import DEV

from decoy.alarm import Alarm
from decoy.gateway import Gateway
from world.generate import Generator

WORLD = Generator(DEV, b"secret").world(range(5))
ADDRESSES = {f"127.0.1.{i + 1}": host.id for i, host in enumerate(WORLD.hosts)}


def test_an_internal_touch_raises_an_alert_naming_the_decoy():
    sent = []
    Alarm(sent.append, approved=set()).touch("10.0.0.9", "h1", "web-x", 22)
    assert sent[0]["source"] == "10.0.0.9"
    assert sent[0]["decoy"] == "web-x"


def test_approved_scanners_and_repeat_touches_stay_quiet():
    sent = []
    alarm = Alarm(sent.append, approved={"10.0.0.2"})
    alarm.touch("10.0.0.2", "h1", "web-x", 22)
    alarm.touch("10.0.0.9", "h1", "web-x", 22)
    alarm.touch("10.0.0.9", "h1", "web-x", 22)
    assert len(sent) == 1


def test_only_services_in_the_world_answer():
    gateway = Gateway(WORLD, ADDRESSES, Alarm(lambda a: None, set()))
    assert gateway.banner("127.0.1.1", 22).startswith(b"SSH-2.0-OpenSSH_9.6p1")
    assert gateway.banner("127.0.1.1", 3389) is None
    assert gateway.banner("127.0.9.9", 22) is None


def test_a_connection_gets_the_banner_and_is_reported():
    async def scenario():
        sent = []
        gateway = Gateway(WORLD, ADDRESSES, Alarm(sent.append, set()))
        server = await asyncio.start_server(
            lambda r, w: gateway.serve(r, w, port=22), "127.0.1.1", 0)
        reader, writer = await asyncio.open_connection(
            "127.0.1.1", server.sockets[0].getsockname()[1])
        banner = await reader.readline()
        writer.close()
        server.close()
        await server.wait_closed()
        return banner, sent

    banner, sent = asyncio.run(scenario())
    assert banner.startswith(b"SSH-2.0-")
    assert sent[0]["decoy"] == WORLD.hosts[0].hostname


def test_a_web_decoy_answers_like_the_nginx_its_world_says_it_runs():
    from world.model import Service
    host = WORLD.hosts[0]
    world = WORLD.only(int(host.id[1:]))
    world.services.append(Service(f"{host.id}-s9", host.id, "nginx", "1.24.0-2ubuntu7", 80,
                                  host.created_at))
    gateway = Gateway(world, {"127.0.1.1": host.id}, Alarm(lambda a: None, set()))
    assert gateway.banner("127.0.1.1", 80) == b""

    async def scenario():
        server = await asyncio.start_server(
            lambda r, w: gateway.serve(r, w, port=80), "127.0.1.1", 0)
        reader, writer = await asyncio.open_connection(
            "127.0.1.1", server.sockets[0].getsockname()[1])
        # HEAD has no body, so the second response is next on the wire: proves keep-alive.
        writer.write(b"HEAD / HTTP/1.1\r\nHost: x\r\n\r\n")
        await writer.drain()
        first = await reader.readuntil(b"\r\n\r\n")
        writer.write(b"GET /missing HTTP/1.1\r\nHost: x\r\n\r\n")
        await writer.drain()
        second = await reader.readuntil(b"\r\n\r\n")
        writer.close()
        server.close()
        await server.wait_closed()
        return first, second

    first, second = asyncio.run(scenario())
    assert first.startswith(b"HTTP/1.1 200 OK")
    assert b"Server: nginx/1.24.0 (Ubuntu)" in first
    assert b"Date: " in first
    assert second.startswith(b"HTTP/1.1 404 Not Found")  # same connection answered again


def test_a_web_decoy_answers_every_pipelined_request_like_nginx():
    from world.model import Service
    host = WORLD.hosts[0]
    world = WORLD.only(int(host.id[1:]))
    world.services.append(Service(f"{host.id}-s9", host.id, "nginx", "1.24.0-2ubuntu7", 80,
                                  host.created_at))
    gateway = Gateway(world, {"127.0.1.1": host.id}, Alarm(lambda a: None, set()))

    async def scenario():
        server = await asyncio.start_server(
            lambda r, w: gateway.serve(r, w, port=80), "127.0.1.1", 0)
        reader, writer = await asyncio.open_connection(
            "127.0.1.1", server.sockets[0].getsockname()[1])
        # two requests in one write; the second closes so the server lets go after both
        writer.write(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n"
                     b"GET /missing HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
        await writer.drain()
        data = await reader.read()
        server.close()
        await server.wait_closed()
        return data

    data = asyncio.run(scenario())
    assert data.count(b"HTTP/1.1 ") == 2  # both pipelined requests answered
    assert b"HTTP/1.1 200 OK" in data and b"HTTP/1.1 404 Not Found" in data


def test_one_intruder_raises_one_alert_however_many_decoys_they_touch():
    sent, touches, now = [], [], [1000.0]
    alarm = Alarm(sent.append, approved=set(), record=touches.append, clock=lambda: now[0])
    alarm.touch("10.0.0.9", "h1", "web-x", 22)
    alarm.touch("10.0.0.9", "h2", "web-y", 80)
    alarm.touch("10.0.0.7", "h1", "web-x", 22)
    assert [a["source"] for a in sent] == ["10.0.0.9", "10.0.0.7"]
    assert len(touches) == 3  # every touch is still kept

    now[0] += 3601
    alarm.touch("10.0.0.9", "h3", "web-z", 22)
    assert len(sent) == 3  # back after an hour: say so again
