import asyncio
import struct
import time

from test_generate import DEV

from decoy.alarm import Alarm
from decoy.gateway import Gateway
from decoy.record import PROBES, record
from decoy.replay import Replay
from world.generate import Generator
from world.model import Service

EPOCH = 11644473600


def filetime(at):
    return struct.pack("<Q", int((at + EPOCH) * 10**7))


def recording(replies, name="lab-ledger", at=1_700_000_000):
    return {"name": name, "at": at, "replies": [[p.hex(), r.hex()] for p, r in replies]}


def test_a_service_that_speaks_first_does_so_and_under_the_decoys_own_name():
    r = Replay(recording([(b"", b"220 lab-ledger ESMTP ready\r\n")]))
    assert r.greeting("mail-x7", 0) == b"220 mail-x7 ESMTP ready\r\n"
    assert r.answer(b"EHLO there\r\n", "mail-x7", 0) == b""


def test_the_recorded_opening_most_like_the_visitors_first_bytes_decides_the_reply():
    r = Replay(recording([(b"\0\0\0\x54\xffSMB", b"one"), (b"\0\0\0\x66\xfeSMB", b"two"), (b"GET / HTTP/1.0\r\n\r\n", b"")]))
    assert r.greeting("x", 0) == b""
    assert r.answer(b"\0\0\0\xe8\xfeSMB@\0", "x", 0) == b"two"
    assert r.answer(b"\0\0\0\x20\xffSMBr", "x", 0) == b"one"
    assert r.answer(b"GET /x HTTP/1.1\r\n", "x", 0) == b""      # the real one hung up, so do we
    assert r.answer(b"zzzz", "x", 0) == b""
    assert r.answer(b"", "x", 0) == b""


def test_names_keep_their_field_width_and_times_are_current():
    then, now = 1_700_000_000, 1_800_000_000
    reply = (b"AA" + b"lab-ledger".ljust(16, b"\0") + b"LAB-LEDGER".ljust(16, b"\0") + filetime(then + 3.5)
             + "lab-ledger".encode("utf-16le") + b"ZZ")
    out = Replay(recording([(b"q", reply)], at=then)).answer(b"q", "web9", now)
    assert out == (b"AA" + b"web9".ljust(16, b"\0") + b"WEB9".ljust(16, b"\0") + filetime(now)
                   + "web9".encode("utf-16le") + b"ZZ")
    long = Replay(recording([(b"q", b"lab-ledger".ljust(16, b"\0") + b"!")])).answer(b"q", "a-very-long-host-name", 0)
    assert long == b"a-very-long-hos\0" + b"!"       # a field cannot grow, and ends in a zero


def test_recording_asks_a_real_service_once_per_opening_and_keeps_only_the_first_reply():
    async def scenario():
        seen = []

        async def speak(reader, writer):
            data = await reader.read(100)
            seen.append(data)
            if data.startswith(b"GET"):
                writer.write(b"HTTP/1.0 400 no\r\n")
            await writer.drain()
            writer.close()
        server = await asyncio.start_server(speak, "127.0.3.1", 0)
        port = server.sockets[0].getsockname()[1]
        got = await asyncio.to_thread(record, "127.0.3.1", port, 0.3)
        server.close()
        return got, seen

    got, seen = asyncio.run(scenario())
    assert len(seen) == len(PROBES) == len(got["replies"])
    assert Replay(got).answer(b"GET / HTTP/1.0\r\n", "x", 0) == b"HTTP/1.0 400 no\r\n"
    assert abs(got["at"] - time.time()) < 5


def world_with_smb():
    world = Generator(DEV, b"secret").world(range(1))
    host = world.hosts[0]
    world.services.append(Service(f"{host.id}-s9", host.id, "smbd", "", 445, host.created_at))
    return world, host


def test_the_gateway_plays_a_recording_reports_the_touch_and_does_not_wait_for_ever():
    world, host = world_with_smb()

    async def scenario():
        sent = []
        replies = {"smbd:445": recording([(b"\0\0\0\x66\xfeSMB", b"hello from lab-ledger")])}
        gateway = Gateway(world, {"127.0.3.2": host.id}, Alarm(sent.append, set()), replies, patience=0.3)
        server = await asyncio.start_server(lambda r, w: gateway.serve(r, w, port=445), "127.0.3.2", 0)
        at = server.sockets[0].getsockname()[1]
        reader, writer = await asyncio.open_connection("127.0.3.2", at)
        writer.write(b"\0\0\0\xe8\xfeSMB" + b"\0" * 200)
        answer = await asyncio.wait_for(reader.read(), 3)
        silent, _ = await asyncio.open_connection("127.0.3.2", at)
        nothing = await asyncio.wait_for(silent.read(), 3)
        server.close()
        return answer, nothing, sent
    answer, nothing, sent = asyncio.run(scenario())
    assert answer == b"hello from " + host.hostname.encode() and nothing == b""
    assert sent[0]["port"] == 445


def test_fakes_offer_a_service_only_when_there_is_a_recording_of_it():
    from decoy.serve import banner_ports
    target = Generator(DEV, b"x").world(range(4))
    for h in target.hosts:
        target.services.append(Service(f"{h.id}-s9", h.id, "smbd", "", 445, h.created_at))
    plain = Generator(target, b"s").world(range(50))
    more = Generator(target, b"s", recorded={"smbd"}).world(range(50))
    assert not [s for s in plain.services if s.name == "smbd"] and 445 not in banner_ports(plain)
    assert len([s for s in more.services if s.name == "smbd"]) == 50 and 445 in banner_ports(more)
    assert plain.hosts == more.hosts and plain.files == more.files      # nothing else moves
