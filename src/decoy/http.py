"""A faithful-enough nginx responder: it answers a real HTTP request the way the
nginx the decoy claims to run would, so one request no longer tells fake from real."""
from datetime import datetime
from email.utils import format_datetime

WELCOME = (
    "<!DOCTYPE html>\n<html>\n<head>\n<title>Welcome to nginx!</title>\n<style>\n"
    "html { color-scheme: light dark; }\nbody { width: 35em; margin: 0 auto;\n"
    "font-family: Tahoma, Verdana, Arial, sans-serif; }\n</style>\n</head>\n<body>\n"
    "<h1>Welcome to nginx!</h1>\n"
    "<p>If you see this page, the nginx web server is successfully installed and\n"
    "working. Further configuration is required.</p>\n\n"
    "<p>For online documentation and support please refer to\n"
    '<a href="http://nginx.org/">nginx.org</a>.<br/>\n'
    "Commercial support is available at\n"
    '<a href="http://nginx.com/">nginx.com</a>.</p>\n\n'
    "<p><em>Thank you for using nginx.</em></p>\n</body>\n</html>\n"
).encode()


def _server(version: str) -> bytes:
    """"1.24.0-2ubuntu7" -> b"nginx/1.24.0 (Ubuntu)", as the real banner reads."""
    upstream = version.split(":")[-1].partition("-")[0]
    return b"nginx/%s (Ubuntu)" % upstream.encode()


def _error_body(code: int, text: bytes, server: bytes) -> bytes:
    return (b"<html>\r\n<head><title>%d %s</title></head>\r\n<body>\r\n"
            b"<center><h1>%d %s</h1></center>\r\n"
            b"<hr><center>%s</center>\r\n</body>\r\n</html>\r\n"
            % (code, text, code, text, server))


def _message(status: bytes, headers: list[tuple[bytes, bytes]], body: bytes, head_only: bool) -> bytes:
    out = b"HTTP/1.1 " + status + b"\r\n"
    out += b"".join(name + b": " + value + b"\r\n" for name, value in headers)
    out += b"\r\n"
    return out if head_only else out + body


def respond(version: str, request: bytes, last_modified: datetime, now: datetime) -> tuple[bytes, bool]:
    """Return (raw response, keep the connection alive?). ("", False) means say nothing and close."""
    line, _, rest = request.partition(b"\r\n")
    parts = line.split()
    if len(parts) < 3:
        return b"", False
    method, path, proto = parts[0], parts[1], parts[2]

    headers = {}
    for header in rest.split(b"\r\n"):
        name, sep, value = header.partition(b":")
        if sep:
            headers[name.strip().lower()] = value.strip()
    connection = headers.get(b"connection", b"").lower()
    if proto == b"HTTP/1.1":
        keep_alive = connection != b"close"
    elif proto == b"HTTP/1.0":
        keep_alive = connection == b"keep-alive"
    else:
        keep_alive = False

    server = _server(version)
    date = format_datetime(now, usegmt=True).encode()
    conn_header = b"keep-alive" if keep_alive else b"close"
    head_only = method == b"HEAD"

    if method not in (b"GET", b"HEAD"):
        body = _error_body(405, b"Not Allowed", server)
        status = b"405 Not Allowed"
    elif path == b"/":
        body = WELCOME
        lm = format_datetime(last_modified, usegmt=True).encode()
        etag = b'"%x-%x"' % (int(last_modified.timestamp()), len(body))
        headers_out = [
            (b"Server", server), (b"Date", date), (b"Content-Type", b"text/html"),
            (b"Content-Length", b"%d" % len(body)), (b"Last-Modified", lm),
            (b"Connection", conn_header), (b"ETag", etag), (b"Accept-Ranges", b"bytes"),
        ]
        return _message(b"200 OK", headers_out, body, head_only), keep_alive
    else:
        body = _error_body(404, b"Not Found", server)
        status = b"404 Not Found"

    headers_out = [
        (b"Server", server), (b"Date", date), (b"Content-Type", b"text/html"),
        (b"Content-Length", b"%d" % len(body)), (b"Connection", conn_header),
    ]
    return _message(status, headers_out, body, head_only), keep_alive
