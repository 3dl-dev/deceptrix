"""The lab company's file service: a web application like any other Site, but holding one named file
that marks it as the thing worth protecting. A real login reaches the file; a fake login is refused
exactly as a wrong password is, and raises the alarm. The file's body is invented from the seed, so a
run is repeatable and nothing real is ever served."""
from html import escape

from world.seed import stream

from .sites import Site

ROWS = ("Opening balance", "Receipts", "Disbursements", "Accruals", "Adjustments", "Closing balance")


class FileService(Site):
    def __init__(self, host, words, secret, signin, prize="close.xlsx"):
        super().__init__(host, words, secret, signin)
        self.prize = prize
        self.prize_path = f"/files/{prize}"
        rng = stream(secret, f"file:{host}:{prize}", 0)
        # An invented spreadsheet-like body: labels and numbers only, no real content.
        lines = [f"{label}\t{rng.randrange(1000, 9_000_000) / 100:.2f}" for label in ROWS]
        self.prize_body = f"{prize}\n" + "\n".join(lines) + "\n"
        self._files = {prize: self.prize_body}

    def _authed(self, headers, source):
        from http.cookies import SimpleCookie
        sent = SimpleCookie(headers.get("cookie", "")).get(self.cookie)
        return bool(sent and self.signin.valid(self.host, sent.value, source))

    def respond(self, method, path, headers, body, source):
        clean = path.split("?")[0]
        if clean == self.login_path or not clean.startswith("/files"):
            return super().respond(method, path, headers, body, source)
        if not self._authed(headers, source):
            return 303, {"Location": self.login_path}, ""       # same as a page that does not exist
        if clean == "/files":
            items = "".join(f'<li><a href="/files/{escape(n)}">{escape(n)}</a></li>' for n in self._files)
            return 200, {}, self._html("Files", f"<h1>Files</h1><ul>{items}</ul>")
        name = clean[len("/files/"):]
        if name not in self._files:
            return 404, {}, self._html("Not found", "<h1>Not found</h1>")
        return 200, {"Content-Type": "text/plain; charset=utf-8"}, self._files[name]
