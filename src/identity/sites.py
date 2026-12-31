"""The lab company's web applications. Real and fake ones are the same code, so nothing about a site
says which it is; only whether a saved login gets in differs. Browser history on the laptop is made
from `pages`, so every address in it is one the site serves."""
import re
from datetime import datetime, timezone
from html import escape
from http.cookies import SimpleCookie
from urllib.parse import parse_qs

from world.seed import stream

FEWEST_WORDS = 6
LOGIN_PATHS = ("/login", "/signin", "/auth/login", "/account/login", "/users/sign_in", "/session/new")
FIELDS = (("username", "password"), ("email", "password"), ("user", "pass"), ("login", "password"),
          ("userid", "passwd"))
COOKIES = ("session", "sid", "sessionid", "auth", "_session_id")
REFUSED = ("Invalid username or password.", "Incorrect username or password.",
           "The username or password is incorrect.", "Login failed. Please try again.")


def _derive_identity(host, secret):
    """The one place a site's seed-derived identity is drawn, in a fixed order. Returns the rng MID-STREAM
    (so Site keeps drawing from the same position) plus (login_path, fields, cookie, refused). Any code that
    needs only one of these -- e.g. the enrolment reply, which must tell the agent the cookie NAME to plant
    under -- goes through this, so a standalone lookup and a built Site can never disagree."""
    rng = stream(secret, f"site:{host}", 0)
    login_path, fields = rng.choice(LOGIN_PATHS), rng.choice(FIELDS)
    cookie, refused = rng.choice(COOKIES), rng.choice(REFUSED)
    return rng, login_path, fields, cookie, refused


def cookie_name(host, secret):
    """The seed-derived cookie name for a host's decoy site: what the agent must plant its cookie under for
    the ride to be recognised. The controller returns this per cookie fake so the agent never guesses it."""
    return _derive_identity(host, secret)[3]


def login_form(host, secret, origin):
    """The fully-assembled saved-login form the agent plants for a password fake, so it submits to the decoy
    sign-in the site actually serves. `origin` is that site's exact serving origin (scheme://authority) --
    the serve layer's to supply, since scheme, port and realm are deployment facts, not seed-derived. The
    login path and field names ARE seed-derived (the same draw the Site uses), so site and planted row agree.
    The controller returns this verbatim; the agent never reassembles it."""
    _, login_path, fields, _, _ = _derive_identity(host, secret)
    base = origin.rstrip("/")
    return {"origin_url": base + login_path, "signon_realm": base + "/",
            "username_element": fields[0], "password_element": fields[1]}


class Site:
    def __init__(self, host, words, secret, signin, on_visit=None, laptop=None):
        """words: the company's own, the only source of page names. on_visit+laptop mark a DECOY site:
        every GET of it is a visit touch (CONTRACTS §3), reported for the laptop it was planted on. A real
        company site leaves on_visit None and reports nothing."""
        words = sorted(set(words))
        if len(words) < FEWEST_WORDS:
            raise ValueError(f"a site needs at least {FEWEST_WORDS} of the company's words")
        rng, self.login_path, self.fields, self.cookie, self.refused = _derive_identity(host, secret)
        self.host, self.signin, self.on_visit, self.laptop = host, signin, on_visit, laptop
        self.name = re.split(r"[.\-_]", host)[0].title()
        self.look = (f"body{{font-family:{rng.choice(['sans-serif', 'Arial', 'Verdana', 'Georgia'])};"
                     f"margin:{rng.randrange(8, 48)}px;color:#{rng.randrange(0x40):02x}{rng.randrange(0x40):02x}"
                     f"{rng.randrange(0x50):02x}}}")
        self.pages = self._pages(rng, words)
        self.titles = dict(self.pages)

    def _pages(self, rng, words):
        join, order = rng.choice([" - ", " | ", " · "]), rng.random() < 0.5

        def title(text):
            return join.join([text, self.name] if order else [self.name, text])

        sections = rng.sample(words, rng.randrange(3, min(6, len(words))))
        out = [("/", self.name)]
        for section in sections:
            out.append((f"/{section}", title(section.title())))
            for word in rng.sample([w for w in words if w != section], rng.randrange(1, 4)):
                out.append((f"/{section}/{word}", title(f"{section.title()} {word}")))
        return out

    def _html(self, title, body):
        return (f"<!DOCTYPE html>\n<html><head><title>{escape(title)}</title><style>{self.look}</style></head>"
                f"<body>{body}</body></html>\n")

    def _form(self, message=""):
        user, password = self.fields
        return self._html(self.name, (f"<p>{message}</p>" if message else "") +
                          f'<h1>{escape(self.name)}</h1><form method="post" action="{self.login_path}">'
                          f'<input name="{user}" autocomplete="username"><input name="{password}" type="password" '
                          'autocomplete="current-password"><button>Log in</button></form>')

    def respond(self, method, path, headers, body, source) -> tuple[int, dict, str]:
        """Status, headers and body for one request. headers: names in lower case."""
        path = path.split("?")[0]
        if self.on_visit is not None and not (path == self.login_path and method == "POST"):
            self.on_visit({"at": datetime.now(timezone.utc).isoformat(), "source": source,
                           "laptop": self.laptop, "service": self.host, "user": None, "kind": "visit"})
        if path == self.login_path:
            if method != "POST":
                return 200, {}, self._form()
            form = parse_qs(body)
            user, password = (form.get(f, [""])[0] for f in self.fields)
            token = self.signin.sign_in(self.host, user, password, source)
            if token is None:
                return 401, {}, self._form(self.refused)
            return 303, {"Location": "/", "Set-Cookie": f"{self.cookie}={token}; Path=/; HttpOnly"}, ""
        sent = SimpleCookie(headers.get("cookie", "")).get(self.cookie)
        if not (sent and self.signin.valid(self.host, sent.value, source)):
            return 303, {"Location": self.login_path}, ""       # the same for pages that do not exist
        if path not in self.titles:
            return 404, {}, self._html("Not found", "<h1>Not found</h1>")
        links = "".join(f'<li><a href="{p}">{escape(t)}</a></li>' for p, t in self.pages)
        return 200, {}, self._html(self.titles[path], f"<h1>{escape(self.titles[path])}</h1><ul>{links}</ul>")
