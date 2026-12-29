"""Records the first thing a service says, to each of a few common openings.

Runs on the machine that offers the service, on standard Python only: python3 record.py <port>...
Never logs in, sends nothing after the opening, and keeps one reply per opening.
"""
import json
import socket
import struct
import sys
import time


def _netbios(body):
    return struct.pack(">I", len(body)) + body


def _smb1():
    names = b"".join(b"\2" + d + b"\0" for d in (b"NT LM 0.12", b"SMB 2.002", b"SMB 2.???"))
    return _netbios(b"\xffSMB\x72" + b"\0" * 4 + b"\x18" + struct.pack("<H", 0xC853) + b"\0" * 12
                    + struct.pack("<HHHH", 0xFFFF, 0xFFFE, 0, 0) + b"\0" + struct.pack("<H", len(names)) + names)


def _smb2():
    dialects = (0x0202, 0x0210, 0x0300, 0x0302)
    header = b"\xfeSMB" + struct.pack("<HHIHHIIQIIQ", 64, 0, 0, 0, 31, 0, 0, 0, 0xFEFF, 0, 0) + b"\0" * 16
    return _netbios(header + struct.pack("<HHHHI", 36, len(dialects), 1, 0, 0) + b"\x11" * 16 + b"\0" * 8
                    + struct.pack("<4H", *dialects))


# Nothing at all, for services that speak first; then what common scanners and clients open with.
PROBES = [b"", b"GET / HTTP/1.0\r\n\r\n", b"\r\n\r\n", _smb1(), _smb2()]


def record(address, port, patience=3.0):
    replies = []
    for probe in PROBES:
        with socket.create_connection((address, port), patience) as s:
            s.settimeout(patience)
            try:
                if probe:
                    s.sendall(probe)
                reply = s.recv(4096)
            except OSError:
                reply = b""
        replies.append([probe.hex(), reply.hex()])
    return {"name": socket.gethostname(), "at": time.time(), "replies": replies}


if __name__ == "__main__":
    print(json.dumps({port: record("127.0.0.1", int(port)) for port in sys.argv[1:]}))
