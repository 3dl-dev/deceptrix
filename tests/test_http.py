import re
from datetime import datetime, timezone

from decoy import http

VERSION = "1.24.0-2ubuntu7"
LM = datetime(2026, 12, 24, 17, 48, 23, tzinfo=timezone.utc)
NOW = datetime(2026, 12, 26, 0, 59, 28, tzinfo=timezone.utc)


def headers(resp):
    head = resp.split(b"\r\n\r\n", 1)[0]
    return head.split(b"\r\n")


def test_get_root_is_200_with_the_real_welcome_page_and_nginx_headers():
    resp, keep = http.respond(VERSION, b"GET / HTTP/1.1\r\nHost: x\r\n\r\n", LM, NOW)
    head, body = resp.split(b"\r\n\r\n", 1)
    assert head.split(b"\r\n")[0] == b"HTTP/1.1 200 OK"
    assert b"Server: nginx/1.24.0 (Ubuntu)" in head
    assert b"Date: Sat, 26 Dec 2026 00:59:28 GMT" in head
    assert b"Last-Modified: Thu, 24 Dec 2026 17:48:23 GMT" in head
    assert b'ETag: "6b2d5ae7-267"' in head        # hex(mtime)-hex(615), as nginx computes it
    assert b"Content-Length: 615" in head
    assert b"Accept-Ranges: bytes" in head
    assert len(body) == 615
    assert body == http.WELCOME and len(http.WELCOME) == 615


def test_header_order_matches_nginx():
    resp, _ = http.respond(VERSION, b"GET / HTTP/1.1\r\n\r\n", LM, NOW)
    names = [h.split(b":")[0] for h in headers(resp)[1:]]
    assert names == [b"Server", b"Date", b"Content-Type", b"Content-Length",
                     b"Last-Modified", b"Connection", b"ETag", b"Accept-Ranges"]


def test_missing_path_is_404_with_the_162_byte_nginx_body():
    resp, _ = http.respond(VERSION, b"GET /nope HTTP/1.1\r\n\r\n", LM, NOW)
    head, body = resp.split(b"\r\n\r\n", 1)
    assert head.split(b"\r\n")[0] == b"HTTP/1.1 404 Not Found"
    assert b"Content-Length: 162" in head
    assert len(body) == 162
    assert b"Date: " in head


def test_unsupported_method_is_405_with_the_166_byte_body():
    for method in (b"DELETE", b"PUT", b"POST"):
        resp, _ = http.respond(VERSION, method + b" / HTTP/1.1\r\n\r\n", LM, NOW)
        head, body = resp.split(b"\r\n\r\n", 1)
        assert head.split(b"\r\n")[0] == b"HTTP/1.1 405 Not Allowed"
        assert b"Content-Length: 166" in head
        assert len(body) == 166


def test_head_returns_headers_but_no_body():
    resp, _ = http.respond(VERSION, b"HEAD / HTTP/1.1\r\n\r\n", LM, NOW)
    assert resp.endswith(b"\r\n\r\n")
    assert b"Content-Length: 615" in resp     # advertises the length it would send
    assert resp.split(b"\r\n\r\n", 1)[1] == b""


def test_date_is_rfc7231_imf_fixdate():
    resp, _ = http.respond(VERSION, b"GET / HTTP/1.1\r\n\r\n", LM, NOW)
    date = next(h for h in headers(resp) if h.startswith(b"Date: "))[6:]
    assert re.fullmatch(rb"[A-Z][a-z]{2}, \d{2} [A-Z][a-z]{2} \d{4} \d{2}:\d{2}:\d{2} GMT", date)


def test_keep_alive_follows_protocol_and_connection_header():
    _, keep11 = http.respond(VERSION, b"GET / HTTP/1.1\r\n\r\n", LM, NOW)
    assert keep11 is True
    _, keep10 = http.respond(VERSION, b"GET / HTTP/1.0\r\n\r\n", LM, NOW)
    assert keep10 is False
    resp, closed = http.respond(VERSION, b"GET / HTTP/1.1\r\nConnection: close\r\n\r\n", LM, NOW)
    assert closed is False
    assert b"Connection: close" in resp
    resp, kept = http.respond(VERSION, b"GET / HTTP/1.0\r\nConnection: keep-alive\r\n\r\n", LM, NOW)
    assert kept is True
    assert b"Connection: keep-alive" in resp


def test_malformed_request_says_nothing_and_closes():
    assert http.respond(VERSION, b"", LM, NOW) == (b"", False)
    assert http.respond(VERSION, b"garbage\r\n\r\n", LM, NOW) == (b"", False)
