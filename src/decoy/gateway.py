"""Answers for decoy hosts. It only ever replies; it never connects anywhere."""
import asyncio
import time
from datetime import datetime, timezone

from . import http
from .replay import Replay


def ssh_version(package: str) -> str:
    """"1:9.6p1-3ubuntu13.20" -> "OpenSSH_9.6p1 Ubuntu-3ubuntu13.20", as the real one says."""
    upstream, _, revision = package.split(":")[-1].partition("-")
    return f"OpenSSH_{upstream}" + (f" Ubuntu-{revision}" if "ubuntu" in revision else "")


class Gateway:
    def __init__(self, world, addresses: dict[str, str], alarm, replies=None, patience=10):
        """addresses maps a local IP the gateway listens on to a host id. replies: recordings of
        real services by "name:port", played back by decoys that offer one."""
        self.replies = {k: Replay(r) for k, r in (replies or {}).items()}
        self.patience = patience
        self.alarm = alarm
        hosts = {h.id: h for h in world.hosts}
        self.hosts = {ip: hosts[host_id] for ip, host_id in addresses.items()}
        self.services = {(s.host_id, s.port): s for s in world.services}

    def banner(self, address: str, port: int) -> bytes | None:
        host = self.hosts.get(address)
        service = host and self.services.get((host.id, port))
        if service is None:
            return None
        if service.name == "sshd":
            return f"SSH-2.0-{ssh_version(service.version)}\r\n".encode()
        return b""

    async def _http(self, reader, writer, host, service):
        """A keep-alive loop: answer each request like nginx, stay open if asked.

        Requests are framed on the blank-line boundary so several pipelined in one
        read are all answered, as a real server does.
        """
        buffer = b""
        while True:
            while b"\r\n\r\n" in buffer:
                request, _, buffer = buffer.partition(b"\r\n\r\n")
                response, keep_alive = http.respond(
                    service.version, request, host.created_at, datetime.now(timezone.utc))
                if not response:
                    return
                writer.write(response)
                await writer.drain()
                if not keep_alive:
                    return
            chunk = await asyncio.wait_for(reader.read(4096), timeout=10)
            if not chunk:
                return
            buffer += chunk

    async def serve(self, reader, writer, port: int):
        address = writer.get_extra_info("sockname")[0]
        source = writer.get_extra_info("peername")[0]
        host = self.hosts.get(address)
        service = host and self.services.get((host.id, port))
        try:
            if service is None:
                return
            self.alarm.touch(source, host.id, host.hostname, port)
            if service.name == "sshd":
                writer.write(self.banner(address, port))
                await writer.drain()
                await asyncio.wait_for(reader.read(1024), timeout=10)
            elif service.name == "nginx":
                await self._http(reader, writer, host, service)
            elif played := self.replies.get(f"{service.name}:{port}"):
                writer.write(played.greeting(host.hostname, time.time()))
                await writer.drain()
                opening = await asyncio.wait_for(reader.read(1024), timeout=self.patience)
                writer.write(played.answer(opening, host.hostname, time.time()))
                await writer.drain()
        except (asyncio.TimeoutError, ConnectionError):
            pass
        finally:
            writer.close()
