"""Enough of bash to run what a visitor types, on a decoy's imaginary machine.

Nothing here starts a process or opens a file: commands and the disk belong to the Machine.
Steps and output are limited, so a loop cannot hold up the gateway.
"""
import fnmatch
import re
import time
from itertools import islice

STEPS, OUTPUT, DEPTH = 5_000, 200_000, 40
SECONDS = 60                # for one line, sleeping included
OPERATORS = ("<<<", "<<-", "&>>", "<<", ">>", "&&", "||", ";;", "&>", ">&", "<&", "|&", ">|", "<>",
             ";", "&", "|", "<", ">", "(", ")", "\n")
RESERVED = {"if", "then", "elif", "else", "fi", "for", "in", "do", "done", "while", "until", "case",
            "esac", "{", "}", "!", "[[", "function"}
BUILTINS = {"echo", "printf", "test", "[", "cd", "pwd", "true", "false", ":", "exit", "logout", "export",
            "unset", "set", "shopt", "type", "command", "umask", "return", "break", "continue", "local",
            "declare", "readonly", "eval", "exec", "read", "shift", "enable", "help", "alias", "history",
            "source", ".", "wait", "jobs", "hash", "ulimit", "trap", "builtin", "let"}


class Syntax(Exception):
    pass


class Leave(Exception):
    """break, continue, return or exit on its way out."""

    def __init__(self, kind, value=0):
        self.kind, self.value = kind, value


class Spent(Exception):
    """The step or output limit is reached."""


def _closing(text, i, end):
    """Index just past the bracket that closes the one before i."""
    depth, opener = 1, {")": "(", "}": "{"}[end]
    while i < len(text):
        c = text[i]
        if c == "\\":
            i += 1
        elif c in "'\"":
            i = _quoted(text, i)
            continue
        elif c == opener:
            depth += 1
        elif c == end:
            depth -= 1
            if not depth:
                return i + 1
        i += 1
    raise Syntax("unexpected EOF while looking for matching `" + end + "'")


def _quoted(text, i):
    """Index just past the quoted stretch that starts at i."""
    quote, i = text[i], i + 1
    while i < len(text):
        c = text[i]
        if c == quote:
            return i + 1
        if quote == '"' and c == "\\":
            i += 1
        elif quote == '"' and text[i:i + 2] == "$(":
            i = _closing(text, i + 2, ")")
            continue
        i += 1
    raise Syntax(f"unexpected EOF while looking for matching `{quote}'")


def lex(text):
    """[(kind, value)]: kind is op, word, or fd (a number that belongs to the next redirection)."""
    out, i, heredocs = [], 0, []
    while i < len(text):
        c = text[i]
        if c in " \t":
            i += 1
        elif text[i:i + 2] == "\\\n":
            i += 2
        elif c == "#":
            while i < len(text) and text[i] != "\n":
                i += 1
        elif op := next((o for o in OPERATORS if text.startswith(o, i)), None):
            i += len(op)
            out.append(["op", op])
            if op in ("<<", "<<-"):
                heredocs.append((len(out), op))
            if op == "\n":
                for at, kind in heredocs:
                    raw = out[at][1]
                    mark, body = re.sub(r"['\"\\]", "", raw), []
                    while i < len(text):
                        line, _, _ = text[i:].partition("\n")
                        i += len(line) + 1
                        line = line.lstrip("\t") if kind == "<<-" else line
                        if line == mark:
                            break
                        body.append(line + "\n")
                    out[at] = ["heredoc", ("".join(body), raw == mark)]
                heredocs = []
        else:
            start = i
            while i < len(text) and not (text[i] in " \t\n;&|<>()"):
                if text[i] == "\\":
                    i += 2
                elif text[i] in "'\"":
                    i = _quoted(text, i)
                elif text[i] == "`":
                    i = text.find("`", i + 1) + 1
                    if not i:
                        raise Syntax("unexpected EOF while looking for matching ``'")
                elif text[i:i + 2] in ("$(", "${"):
                    i = _closing(text, i + 2, ")" if text[i + 1] == "(" else "}")
                else:
                    i += 1
            word = text[start:i]
            out.append(["fd" if word.isdigit() and i < len(text) and text[i] in "<>" else "word", word])
    return out


class Parser:
    def __init__(self, text):
        self.tokens, self.i = lex(text), 0
        self.open = 0       # compound commands begun and not yet ended

    def peek(self):
        return self.tokens[self.i] if self.i < len(self.tokens) else ["end", "newline"]

    def next(self):
        token = self.peek()
        self.i += 1
        return token

    def fail(self):
        kind, value = self.peek()
        if kind == "end" and self.open:
            raise Syntax("syntax error: unexpected end of file")
        value = "newline" if value == "\n" else value
        raise Syntax(f"syntax error near unexpected token `{value}'")

    def is_word(self, *values):
        kind, value = self.peek()
        return kind == "word" and value in values

    def is_op(self, *values):
        kind, value = self.peek()
        return kind == "op" and value in values

    def expect(self, value):
        if not (self.is_word(value) or self.is_op(value)):
            self.fail()
        self.i += 1

    def newlines(self):
        while self.is_op("\n"):
            self.i += 1

    def program(self):
        body = self.list()
        if self.peek()[0] != "end":
            self.fail()
        return body

    def list(self, *ends):
        out, joiner = [], ";"
        self.newlines()
        while self.peek()[0] != "end" and not self.is_word(*ends) and not self.is_op(")", ";;"):
            out.append((joiner, self.pipeline()))
            joiner = ";"
            if self.is_op("&&", "||"):
                joiner = self.next()[1]
                self.newlines()
                if self.peek()[0] == "end":
                    self.fail()
                continue
            if self.is_op(";", "&", "\n"):
                self.i += 1
                self.newlines()
            elif self.peek()[0] != "end" and not self.is_word(*ends) and not self.is_op(")", ";;"):
                self.fail()
        return ("list", out)

    def block(self, *ends):
        self.open += 1
        body = self.list(*ends)
        if not body[1] or self.peek()[0] == "end":
            self.fail()
        self.open -= 1
        return body

    def pipeline(self):
        negate = False
        while self.is_word("!"):
            self.i += 1
            negate = not negate
        parts = [self.command()]
        merge = []
        while self.is_op("|", "|&"):
            merge.append(self.next()[1] == "|&")
            self.newlines()
            parts.append(self.command())
        return ("pipe", parts, merge, negate) if negate or len(parts) > 1 else parts[0]

    def command(self):
        kind, value = self.peek()
        node = None
        if kind == "op" and value == "(":
            self.i += 1
            node = ("sub", self.block())
            self.expect(")")
        elif kind == "word" and value in RESERVED:
            node = self.compound(value)
        if node:
            return ("redirect", node, redirects) if (redirects := self.redirects()) else node
        if kind == "word" and self.tokens[self.i + 1:self.i + 3] == [["op", "("], ["op", ")"]]:
            self.i += 3
            self.newlines()
            return ("function", value, self.command())
        assigns, words, redirects = [], [], []
        line = 1 + sum(t == ["op", "\n"] for t in self.tokens[:self.i])
        while True:
            kind, value = self.peek()
            if kind == "word":
                self.i += 1
                if not words and re.match(r"[A-Za-z_]\w*\+?=", value):
                    assigns.append(value)
                else:
                    words.append(value)
            elif more := self.redirects():
                redirects += more
            else:
                break
        if not (assigns or words or redirects):
            self.fail()
        if self.is_op("("):
            self.i += 1
            self.fail()
        return ("run", assigns, words, redirects, line)

    def redirects(self):
        out = []
        while self.peek()[0] == "fd" or self.is_op("<", ">", ">>", "<<", "<<-", "<<<", "&>", "&>>", ">&",
                                                   "<&", ">|", "<>"):
            fd = int(self.next()[1]) if self.peek()[0] == "fd" else None
            op = self.next()[1]
            kind, target = self.next()
            if kind not in ("word", "heredoc", "fd"):
                self.i -= 1
                self.fail()
            out.append((fd, op, target))
        return out

    def compound(self, value):
        self.i += 1
        if value == "{":
            body = self.block("}")
            self.expect("}")
            return body
        if value == "if":
            arms = []
            while True:
                condition = self.block("then")
                self.expect("then")
                arms.append((condition, self.block("elif", "else", "fi")))
                if not self.is_word("elif"):
                    break
                self.i += 1
            otherwise = None
            if self.is_word("else"):
                self.i += 1
                otherwise = self.block("fi")
            self.expect("fi")
            return ("if", arms, otherwise)
        if value in ("while", "until"):
            condition = self.block("do")
            self.expect("do")
            body = self.block("done")
            self.expect("done")
            return ("while", condition, body, value == "until")
        if value == "for":
            kind, name = self.next()
            if kind != "word":
                self.i -= 1
                self.fail()
            words = ['"$@"']
            self.newlines()
            if self.is_word("in"):
                self.i += 1
                words = []
                while self.peek()[0] == "word":
                    words.append(self.next()[1])
            if self.is_op(";"):
                self.i += 1
            self.newlines()
            self.expect("do")
            body = self.block("done")
            self.expect("done")
            return ("for", name, words, body)
        if value == "case":
            subject = self.next()[1]
            self.newlines()
            self.expect("in")
            self.newlines()
            arms = []
            while not self.is_word("esac"):
                if self.is_op("("):
                    self.i += 1
                patterns = [self.next()[1]]
                while self.is_op("|"):
                    self.i += 1
                    patterns.append(self.next()[1])
                self.expect(")")
                arms.append((patterns, self.list("esac")))
                if self.is_op(";;"):
                    self.i += 1
                elif not self.is_word("esac"):
                    self.fail()
                self.newlines()
            self.expect("esac")
            return ("case", subject, arms)
        if value == "[[":
            words = []
            while not self.is_word("]]"):
                kind, word = self.next()
                if kind == "end":
                    self.fail()
                words.append(word)
            self.i += 1
            return ("test", words)
        if value == "function":
            name = self.next()[1]
            if self.is_op("("):
                self.i += 1
                self.expect(")")
            self.newlines()
            return ("function", name, self.command())
        self.i -= 1
        self.fail()


class Bash:
    def __init__(self, machine, interactive=False):
        self.machine, self.interactive = machine, interactive
        self.cwd, self.status, self.args, self.functions = machine.home, 0, [], {}
        self.before, self.line = None, 1
        self.until = time.monotonic() + SECONDS
        self.vars = machine.environment(interactive)
        self.exported = set(self.vars)
        self.steps = self.written = self.depth = 0
        self.mask = 0o002 if machine.user != "root" else 0o022

    # --- running ---

    def run(self, line, out, err, stdin="", until=None) -> int:
        self.steps = self.written = self.depth = 0
        self.until = until or time.monotonic() + SECONDS
        try:
            tree = Parser(line).program()
        except Syntax as problem:
            name = "-bash" if self.interactive else "bash: -c"
            last = line.rstrip("\n").count("\n") + (2 if "end of file" in str(problem) else 1)
            err(f"{name}: {'' if self.interactive else f'line {last}: '}{problem}\n")
            if "near" in str(problem) and not self.interactive:
                err(f"{name}: line 1: `{line.splitlines()[0]}'\n")
            self.status = 2
            return 2
        try:
            self.node(tree, stdin, self._limited(out), self._limited(err))
        except Leave as leave:
            self.status = leave.value if leave.kind in ("exit", "return") else self.status
        except Syntax as problem:       # one that only shows when the word is expanded
            self.complain(err, str(problem))
            self.status = 1
        except (Spent, RecursionError):
            self.status = 137
        return self.status

    def _limited(self, write):
        def limited(text):
            self.written += len(text)
            if self.written > OUTPUT:
                raise Spent
            write(text)
        return limited

    def complain(self, err, text):
        err(f"{'-bash: ' if self.interactive else f'bash: line {self.line}: '}{text}\n")

    def node(self, node, stdin, out, err):
        self.steps += 1
        if self.steps > STEPS or time.monotonic() > self.until:
            raise Spent
        self.status = getattr(self, "do_" + node[0])(node, stdin, out, err)
        return self.status

    def do_list(self, node, stdin, out, err):
        for joiner, part in node[1]:
            if (joiner == "&&" and self.status) or (joiner == "||" and not self.status):
                continue
            self.node(part, stdin, out, err)
        return self.status

    def do_pipe(self, node, stdin, out, err):
        _, parts, merge, negate = node
        for n, part in enumerate(parts):
            if n == len(parts) - 1:
                status = self._apart(part, stdin, out, err) if len(parts) > 1 else \
                    self.node(part, stdin, out, err)
            else:
                caught = []
                self._apart(part, stdin, caught.append, caught.append if merge[n] else err)
                stdin = "".join(caught)
        return int(not status) if negate else status

    def _apart(self, node, stdin, out, err):
        """In a child shell: what it changes is forgotten."""
        kept = self.cwd, dict(self.vars), self.args, dict(self.functions)
        self.depth += 1
        if self.depth > DEPTH:
            raise Spent
        try:
            return self.node(node, stdin, out, err)
        except Leave as leave:
            return leave.value
        finally:
            self.cwd, self.vars, self.args, self.functions = kept
            self.depth -= 1

    def do_sub(self, node, stdin, out, err):
        return self._apart(node[1], stdin, out, err)

    def do_if(self, node, stdin, out, err):
        for condition, body in node[1]:
            if not self.node(condition, stdin, out, err):
                return self.node(body, stdin, out, err)
        return self.node(node[2], stdin, out, err) if node[2] else 0

    def _loop(self, body, stdin, out, err):
        """True when the loop must stop."""
        try:
            self.node(body, stdin, out, err)
        except Leave as leave:
            if leave.kind not in ("break", "continue"):
                raise
            self.status = 0
            if leave.value > 1:
                raise Leave(leave.kind, leave.value - 1)
            return leave.kind == "break"
        return False

    def do_while(self, node, stdin, out, err):
        _, condition, body, until = node
        status = 0
        while bool(self.node(condition, stdin, out, err)) == until:
            if self._loop(body, stdin, out, err):
                return 0
            status = self.status
        return status

    def do_for(self, node, stdin, out, err):
        _, name, words, body = node
        self.status = 0
        for value in self.words(words, err):
            self.vars[name] = value
            if self._loop(body, stdin, out, err):
                return 0
        return self.status

    def do_case(self, node, stdin, out, err):
        subject = self.text(node[1], err)
        for patterns, body in node[2]:
            if any(fnmatch.fnmatchcase(subject, self.text(p, err)) for p in patterns):
                self.status = 0
                return self.node(body, stdin, out, err)
        return 0

    def do_function(self, node, stdin, out, err):
        self.functions[node[1]] = node[2]
        return 0

    def do_test(self, node, stdin, out, err):
        return self.test([w if w in ("&&", "||", "(", ")", "<", ">", "!") else self.text(w, err)
                          for w in node[1]], err, "[[")

    def do_redirect(self, node, stdin, out, err):
        return self._redirected(node[2], stdin, out, err, lambda *io: self.node(node[1], *io))

    def _redirected(self, redirects, stdin, out, err, body):
        sinks, files = {1: out, 2: err}, []
        for fd, op, target in redirects:
            if op in ("<<", "<<-"):
                text, expand = target if len(target) == 2 and not isinstance(target, str) else ("", False)   # no document followed
                stdin = self.text(text, err, quoted=True) if expand else text
                continue
            target = self.text(target, err)
            if op == "<<<":
                stdin = target + "\n"
            elif op in ("<", "<>"):
                text, problem = self.machine.read(self.path(target))
                if problem and problem != "Is a directory":
                    self.complain(err, f"{target}: {problem}")
                    return 1
                stdin = text if (fd or 0) == 0 and not problem else stdin
                if problem and (fd or 0) == 0:
                    stdin = IsDirectory()
            elif op in (">&", "<&") and (target.isdigit() or target == "-"):
                if op == ">&":
                    sinks[fd or 1] = (lambda text: None) if target == "-" else sinks.get(int(target), err)
            else:
                caught = []
                if target == "/dev/null" or target in ("/dev/stdout", "/dev/stderr", "/dev/tty"):
                    sink = {"/dev/stderr": sinks[2], "/dev/null": lambda text: None}.get(target, sinks[1])
                else:
                    problem = self.machine.write(self.path(target), "", ">>" in op)
                    if problem:
                        self.complain(err, f"{target}: {problem}")
                        return 1
                    files.append((self.path(target), caught))
                    sink = caught.append
                for one in (1, 2) if "&" in op else (fd if fd is not None else 1,):
                    sinks[one] = sink
        try:
            return body(stdin, sinks[1], sinks[2])
        finally:
            for path, caught in files:
                if caught:
                    self.machine.write(path, "".join(caught), True)

    def do_run(self, node, stdin, out, err):
        _, assigns, words, redirects, self.line = node
        self.inner = None
        words = self.words(words, err)

        def body(stdin, out, err):
            values = {}
            for item in assigns:
                name, _, value = item.partition("=")
                value = self.text(value, err)
                if name.endswith("+"):
                    name = name[:-1]
                    value = self.vars.get(name, "") + value
                if len(value) > OUTPUT:
                    raise Spent
                values[name] = value
            if not words:
                self.vars.update(values)
                return self.inner or 0
            kept = {k: self.vars.get(k) for k in values}
            self.vars.update(values)
            try:
                return self.command(words, stdin, out, err)
            finally:
                for name, value in kept.items():
                    self.vars.pop(name, None) if value is None else self.vars.__setitem__(name, value)
        return self._redirected(redirects, stdin, out, err, body)

    def command(self, words, stdin, out, err):
        name = words[0]
        if name in self.functions:
            self.depth += 1
            if self.depth > DEPTH:
                raise Spent
            kept, self.args = self.args, words[1:]
            try:
                return self.node(self.functions[name], stdin, out, err)
            except Leave as leave:
                if leave.kind != "return":
                    raise
                return leave.value
            finally:
                self.args = kept
                self.depth -= 1
        if name in BUILTINS:
            method = {"[": "test", ".": "source", ":": "true", "logout": "exit", "declare": "export",
                      "local": "export", "readonly": "export"}.get(name, name)
            built = getattr(self, "b_" + method, None)
            return built(words, stdin, out, err) if built else 0
        if name == "":
            self.complain(err, ": command not found")
            return 127
        if "/" in name:
            path = self.path(name)
            found = self.machine.stat(path)
            if not found:
                self.complain(err, f"{name}: No such file or directory")
                return 127
            if found.kind == "d":
                self.complain(err, f"{name}: Is a directory")
                return 126
            if not self.machine.allowed(path, "x"):
                self.complain(err, f"{name}: Permission denied")
                return 126
            name = path.rsplit("/", 1)[1]
        elif not self.machine.which(name):
            if not self.machine.model:
                self.complain(err, f"{name}: command not found")
                return 127
        return self.machine.execute([name, *words[1:]], stdin, out, err, self, words[0])

    # --- words ---

    def path(self, name):
        full = name if name.startswith("/") else f"{self.cwd}/{name}"
        parts = []
        for part in full.split("/"):
            if part == "..":
                parts[-1:] = []
            elif part not in ("", "."):
                parts.append(part)
        return "/" + "/".join(parts)

    def words(self, raw, err):
        out = []
        for word in raw:
            for one in islice(_braces(word), 2000):
                fields = self._expand(one, err)
                for field in fields:
                    text = "".join(t for t, _ in field)
                    if any(not quoted and re.search(r"[*?\[]", t) for t, quoted in field):
                        pattern = "".join(re.sub(r"([*?\[])", r"[\1]", t) if quoted else t for t, quoted in field)
                        out += self.machine.glob(pattern, self) or [text]
                    else:
                        out.append(text)
        return out

    def text(self, word, err, quoted=False):
        """One word, neither split nor matched against files."""
        return " ".join("".join(t for t, _ in f) for f in self._expand(word, err, whole=True, inside=quoted))

    def _expand(self, word, err, whole=False, inside=False):
        """[[(text, was it quoted)]], one list per field."""
        fields, present = [[]], False

        def add(text, quoted):
            nonlocal present
            if quoted or whole:
                fields[-1].append((text, quoted))
                present = True
                return
            parts = re.split(r"[ \t\n]+", text)
            for n, part in enumerate(parts):
                if n and fields[-1]:
                    fields.append([])
                if part:
                    fields[-1].append((part, False))

        i, quoted = 0, inside
        if word.startswith("~") and not inside:
            name = re.match(r"~([\w-]*)", word)
            home = self.machine.home_of(name[1]) if name[1] else self.vars.get("HOME", self.machine.home)
            if home and word[name.end():name.end() + 1] in ("", "/"):
                fields[-1].append((home, True))
                i = name.end()
        while i < len(word):
            c = word[i]
            if c == "'" and not quoted:
                end = word.index("'", i + 1)
                add(word[i + 1:end], True)
                i = end + 1
            elif c == '"' and not inside:
                quoted = not quoted
                if quoted:
                    add("", True)
                i += 1
            elif c == "\\":
                following = word[i + 1:i + 2]
                if following == "\n":
                    pass
                elif quoted and following not in ('$', '`', '"', "\\"):
                    add("\\" + following, True)
                else:
                    add(following, True)
                i += 2
            elif c == "`":
                end = word.find("`", i + 1)
                if end < 0:
                    raise Syntax("unexpected EOF while looking for matching ``'")
                add(self._substitute(word[i + 1:end], err), quoted)
                i = end + 1
            elif word.startswith("$((", i) and word[_closing(word, i + 2, ")") - 2:][:2] == "))":
                end = _closing(word, i + 2, ")")
                add(str(self.arithmetic(word[i + 3:end - 2], err)), quoted)
                i = end
            elif word.startswith("$(", i):
                end = _closing(word, i + 2, ")")
                add(self._substitute(word[i + 2:end - 1], err), quoted)
                i = end
            elif word.startswith("${", i):
                end = _closing(word, i + 2, "}")
                add(self._parameter(word[i + 2:end - 1], err), quoted)
                i = end
            elif word.startswith("$'", i) and not quoted:
                end = _quoted(word, i + 1)
                add(_escapes(word[i + 2:end - 1]), True)
                i = end
            elif found := re.match(r"\$([A-Za-z_]\w*|[0-9?$#@*!-])", word[i:]):
                if found[1] in "@*" and quoted and found[1] == "@" and not whole:
                    for n, value in enumerate(self.args):
                        if n:
                            fields.append([])
                        add(value, True)
                else:
                    add(self._value(found[1]), quoted)
                i += found.end()
            else:
                end = i + 1
                while end < len(word) and word[end] not in "'\"\\`$":
                    end += 1
                text = word[i:end]
                fields[-1].append((text, quoted))
                i = end
        return [f for f in fields if f] if not whole else (fields if fields[0] else [[("", True)]])

    def _value(self, name):
        if name.isdigit():
            return {0: "-bash" if self.interactive else "bash"}.get(int(name)) or (
                self.args[int(name) - 1] if 0 < int(name) <= len(self.args) else "")
        return {"?": str(self.status), "$": str(self.machine.pid), "#": str(len(self.args)), "!": "",
                "@": " ".join(self.args), "*": " ".join(self.args), "PWD": self.cwd,
                "-": "himBHs" if self.interactive else "hBc"}.get(name, self.vars.get(name, ""))

    def _parameter(self, body, err):
        if found := re.fullmatch(r"#(\w+)", body):
            return str(len(self._value(found[1])))
        found = re.match(r"([A-Za-z_]\w*|[0-9?$#@*!-])", body)
        if not found:
            self.complain(err, f"${{{body}}}: bad substitution")
            raise Leave("exit", 1)
        name, rest = found[1], body[found.end():]
        value = self._value(name)
        if rest[:2] in (":-", ":=", ":+") or rest[:1] in ("-", "=", "+") and rest:
            colon = rest[0] == ":"
            kind, other = rest[int(colon)], rest[int(colon) + 1:]
            missing = not value if colon else name not in self.vars
            if kind == "+":
                return "" if missing else self.text(other, err)
            if missing:
                value = self.text(other, err)
                if kind == "=":
                    self.vars[name] = value
        elif rest[:1] in ("#", "%"):
            greedy = rest[:2] in ("##", "%%")
            pattern = self.text(rest[2 if greedy else 1:], err)
            cuts = range(len(value) + 1)
            if rest[0] == "#":
                hits = [n for n in cuts if fnmatch.fnmatchcase(value[:n], pattern)]
                value = value[(max if greedy else min)(hits):] if hits else value
            else:
                hits = [n for n in cuts if fnmatch.fnmatchcase(value[n:], pattern)]
                value = value[:(min if greedy else max)(hits)] if hits else value
        elif rest[:1] == "/":
            old, _, new = rest.lstrip("/").partition("/")
            if old:
                value = value.replace(self.text(old, err), self.text(new, err), -1 if rest[:2] == "//" else 1)
        elif found := re.fullmatch(r":(\d+)(?::(\d+))?", rest):
            start = int(found[1])
            value = value[start:start + int(found[2])] if found[2] else value[start:]
        return value

    def _substitute(self, line, err):
        caught = []
        try:
            tree = Parser(line).program()
        except Syntax as problem:
            self.complain(err, str(problem))
            return ""
        if tree[1]:
            self.inner = self.status = self._apart(tree, "", caught.append, err)
        return "".join(caught).rstrip("\n")

    def arithmetic(self, text, err):
        text = self.text(text, err, quoted=True)
        text = re.sub(r"[A-Za-z_]\w*", lambda m: str(_number(self.vars.get(m[0], "0"))), text)
        text = text.replace("&&", " and ").replace("||", " or ")
        if len(text) > 200 or "**" in text or "<<" in text or not re.fullmatch(r"[\d\s+\-*/%()<>=!andor]*", text):
            return 0
        try:
            return int(eval(re.sub(r"(?<!/)/(?!/)", "//", re.sub(r"\b0+(\d)", r"\1", text)) or "0",
                            {"__builtins__": {}}))
        except (SyntaxError, ZeroDivisionError, TypeError, ValueError):
            self.complain(err, f"{text}: syntax error: operand expected (error token is \"{text}\")")
            raise Leave("exit", 1)

    # --- builtins ---

    def b_echo(self, words, stdin, out, err):
        words, newline, escapes = words[1:], True, False
        while words and re.fullmatch(r"-[neE]+", words[0]):
            newline &= "n" not in words[0]
            escapes |= "e" in words[0]
            words = words[1:]
        text = " ".join(words)
        out((_escapes(text) if escapes else text) + ("\n" if newline else ""))
        return 0

    def b_printf(self, words, stdin, out, err):
        if words[1:2] == ["--"]:
            words = words[:1] + words[2:]
        if len(words) < 2:
            err("printf: usage: printf [-v var] format [arguments]\n")
            return 2
        layout, values = _escapes(words[1]), words[2:]
        layout = re.sub(r"(%[-0 #+]*\d{0,4})\d*((?:\.\d{1,3})?)\d*(?=[sdiuxXofcbq])", r"\1\2", layout)
        fields = re.findall(r"%[-0 #+]*\d*(?:\.\d+)?[sdiuxXofcbq%]", layout)
        count = sum(not f.endswith("%") for f in fields)
        first = True
        while first or (values and count):
            first = False

            def fill(found):
                if found[0].endswith("%"):
                    return "%"
                value = values.pop(0) if values else ""
                kind = found[0][-1]
                if kind in "sbqc":
                    value = _escapes(value) if kind == "b" else value[:1] if kind == "c" else value
                    return (found[0][:-1] + "s") % value
                return (found[0].replace("i", "d").replace("u", "d")) % (
                    _decimal(value) if kind == "f" else _number(value))
            out(re.sub(r"%[-0 #+]*\d*(?:\.\d+)?[sdiuxXofcbq%]", fill, layout))
        return 0

    def b_test(self, words, stdin, out, err):
        words = words[:]
        if words[0] == "[":
            if words[-1] != "]":
                self.complain(err, "[: missing `]'")
                return 2
            words.pop()
        return self.test(words[1:], err, words[0])

    def test(self, words, err, name):
        where = 0

        def either():
            value = both()
            while where < len(words) and words[where] in ("-o", "||"):
                step()
                value = both() or value
            return value

        def both():
            value = one()
            while where < len(words) and words[where] in ("-a", "&&"):
                step()
                value = one() and value
            return value

        def step():
            nonlocal where
            where += 1
            return words[where - 1]

        def one():
            left = len(words) - where
            if not left:
                raise ValueError("argument expected")
            if words[where] == "!" and left > 1:
                step()
                return not one()
            if words[where] == "(" and left > 2:
                step()
                value = either()
                if where == len(words):
                    raise ValueError("`)' expected")
                step()
                return value
            if left >= 3 and words[where + 1] in BINARY:
                a, op, b = step(), step(), step()
                if name == "[[" and op in ("=", "==", "!="):
                    return fnmatch.fnmatchcase(a, b) == (op != "!=")
                if op == "=~":
                    from .machine import matcher
                    return bool(matcher(b, extended=True)(a))
                if op.startswith("-") and op not in ("-nt", "-ot", "-ef"):
                    for value in (a, b):
                        if not re.fullmatch(r"\s*[-+]?\d+\s*", value) and name != "[[":
                            raise ValueError(f"{value}: integer expression expected")
                    a, b = _number(a), _number(b)
                return BINARY[op](a, b)
            if left >= 2 and re.fullmatch(r"-[a-zA-Z]", words[where]) and words[where + 1] not in ("-a", "-o"):
                op, value = step()[1], step()
                if op in "nz":
                    return bool(value) == (op == "n")
                if op == "t":
                    return self.interactive
                if op == "v":
                    return value in self.vars
                return self.machine.check(op, self.path(value)) if value else False
            return bool(step())

        if not words:
            return 1
        try:
            value = either()
            if where < len(words):
                raise ValueError("too many arguments")
            return int(not value)
        except ValueError as problem:
            self.complain(err, f"{name}: {problem}")
            return 2

    def b_cd(self, words, stdin, out, err):
        words = [w for w in words[1:] if w not in ("-P", "-L", "--")]
        if len(words) > 1:
            self.complain(err, "cd: too many arguments")
            return 1
        target = words[0] if words else self.vars.get("HOME", "/")
        if target == "-":
            if not self.before:
                self.complain(err, "cd: OLDPWD not set")
                return 1
            target = self.before
            out(target + "\n")
        path = self.path(target)
        found = self.machine.stat(path, follow=True)
        problem = ("No such file or directory" if not found else "Not a directory" if found.kind != "d" else
                   "" if self.machine.allowed(path, "x") else "Permission denied")
        if problem:
            self.complain(err, f"cd: {target}: {problem}")
            return 1
        self.before, self.cwd = self.cwd, path
        return 0

    def b_pwd(self, words, stdin, out, err):
        out(self.cwd + "\n")
        return 0

    def b_true(self, *_):
        return 0

    def b_false(self, *_):
        return 1

    def b_exit(self, words, stdin, out, err):
        raise Leave("exit", _number(words[1]) % 256 if len(words) > 1 else self.status)

    def b_return(self, words, stdin, out, err):
        raise Leave("return", _number(words[1]) % 256 if len(words) > 1 else self.status)

    def b_break(self, words, stdin, out, err):
        raise Leave("break", _number(words[1]) if len(words) > 1 else 1)

    def b_continue(self, words, stdin, out, err):
        raise Leave("continue", _number(words[1]) if len(words) > 1 else 1)

    def b_export(self, words, stdin, out, err):
        names = [w for w in words[1:] if not w.startswith("-")]
        for word in names:
            name, equals, value = word.partition("=")
            if equals:
                self.vars[name] = value
            self.exported.add(name)
        if not names:
            for name in sorted(self.exported & self.vars.keys()):
                out(f'declare -x {name}="{self.vars[name]}"\n')
        return 0

    def b_unset(self, words, stdin, out, err):
        for name in words[1:]:
            self.vars.pop(name, None)
            self.functions.pop(name, None)
        return 0

    def b_set(self, words, stdin, out, err):
        if len(words) == 1:
            for name in sorted(self.vars):
                value = self.vars[name]
                out(f"{name}={value if re.fullmatch(r'[-\w./:@%+=,]*', value) else chr(39) + value + chr(39)}\n")
        elif words[1] == "--":
            self.args = words[2:]
        return 0

    def b_type(self, words, stdin, out, err, brief=False):
        status = 0
        for name in words[1:]:
            path = self.machine.which(name)
            if name in RESERVED:
                out(name + "\n" if brief else f"{name} is a shell keyword\n")
            elif name in self.functions or name in BUILTINS:
                kind = "function" if name in self.functions else "shell builtin"
                out(name + "\n" if brief else f"{name} is a {kind}\n")
            elif path:
                out(path + "\n" if brief else f"{name} is {path}\n")
            else:
                status = 1
                if not brief:
                    self.complain(err, f"type: {name}: not found")
        return status

    def b_command(self, words, stdin, out, err):
        if words[1:2] in (["-v"], ["-V"]):
            return self.b_type(words[1:], stdin, out, err, brief=words[1] == "-v")
        words = [w for n, w in enumerate(words[1:]) if n or w != "-p"]
        kept, self.functions = self.functions, {}
        try:
            return self.command(words, stdin, out, err) if words else 0
        finally:
            self.functions = kept

    b_builtin = b_command

    def b_umask(self, words, stdin, out, err):
        if len(words) == 1:
            out(f"{self.mask:04o}\n")
        elif re.fullmatch(r"[0-7]{1,4}", words[1]):
            self.mask = int(words[1], 8)
        return 0

    def b_eval(self, words, stdin, out, err):
        try:
            tree = Parser(" ".join(words[1:])).program()
        except Syntax as problem:
            self.complain(err, f"eval: {problem}")
            return 2
        return self.node(tree, stdin, out, err)

    def b_exec(self, words, stdin, out, err):
        if len(words) > 1:
            raise Leave("exit", self.command(words[1:], stdin, out, err))
        return 0

    def b_source(self, words, stdin, out, err):
        text, problem = self.machine.read(self.path(words[1])) if len(words) > 1 else ("", "")
        if problem:
            self.complain(err, f"{words[1]}: {problem}")
            return 1
        return self.b_eval(["eval", text], stdin, out, err) if text.strip() else 0

    def b_read(self, words, stdin, out, err):
        line = stdin.split("\n", 1)[0] if stdin else ""
        names = [w for w in words[1:] if not w.startswith("-")] or ["REPLY"]
        values = line.split(None, len(names) - 1)
        for n, name in enumerate(names):
            self.vars[name] = values[n] if n < len(values) else ""
        return 0 if stdin else 1

    def b_shift(self, words, stdin, out, err):
        self.args = self.args[_number(words[1]) if len(words) > 1 else 1:]
        return 0

    def b_let(self, words, stdin, out, err):
        value = 0
        for word in words[1:]:
            name, _, text = word.partition("=")
            value = self.arithmetic(text, err)
            self.vars[name] = str(value)
        return int(not value)

    def b_history(self, words, stdin, out, err):
        lines, _ = self.machine.read(self.machine.home + "/.bash_history")
        if self.interactive:
            for n, line in enumerate((lines or "").splitlines(), 1):
                out(f"{n:5d}  {line}\n")
        return 0

    def b_enable(self, words, stdin, out, err):
        for name in sorted(BUILTINS):
            out(f"enable {name}\n")
        return 0


class IsDirectory(str):
    """Standard input that is a directory: reading it is an error."""


BINARY = {"=": lambda a, b: a == b, "==": lambda a, b: a == b, "!=": lambda a, b: a != b,
          "<": lambda a, b: a < b, ">": lambda a, b: a > b, "=~": None,
          "-eq": lambda a, b: a == b, "-ne": lambda a, b: a != b, "-lt": lambda a, b: a < b,
          "-le": lambda a, b: a <= b, "-gt": lambda a, b: a > b, "-ge": lambda a, b: a >= b,
          "-nt": lambda a, b: False, "-ot": lambda a, b: False, "-ef": lambda a, b: a == b}


def _number(text):
    found = re.match(r"\s*[-+]?\d+", str(text))
    return int(found[0]) if found and len(found[0]) < 20 else 0


def _decimal(text):
    found = re.match(r"\s*[-+]?\d{1,30}(\.\d*)?", str(text))
    return float(found[0]) if found else 0.0


def _braces(word):
    """a{b,c}d and {1..5}; anything else as it is."""
    if "'" in word or '"' in word or "$" in word:
        yield word
        return
    if found := re.search(r"\{(-?\d{1,4})\.\.(-?\d{1,4})\}", word):
        a, b = int(found[1]), int(found[2])
        middle = [str(n) for n in range(a, b + (1 if b >= a else -1), 1 if b >= a else -1)]
    elif found := re.search(r"\{([^{}]*,[^{}]*)\}", word):
        middle = found[1].split(",")
    else:
        middle = []
    if not middle or len(middle) > 1000:
        yield word
        return
    for one in middle:      # one at a time, so the caller can stop a word that multiplies without end
        yield from _braces(word[:found.start()] + one + word[found.end():])


def _escapes(text):
    simple = {"n": "\n", "t": "\t", "r": "\r", "\\": "\\", "a": "\a", "b": "\b", "e": "\x1b", "f": "\f",
              "v": "\v", "'": "'", '"': '"'}

    def one(found):
        code = found[1]
        if code[0] == "x" and len(code) > 1:
            return chr(int(code[1:], 16))
        if code[0] in "01234567":
            return chr(int(code, 8) & 255)
        return simple.get(code, "\\" + code)
    return re.sub(r"\\(x[0-9a-fA-F]{1,2}|0?[0-7]{1,3}|.)", one, text, flags=re.S)
