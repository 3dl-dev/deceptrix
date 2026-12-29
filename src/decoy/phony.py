"""A model playing the shell of one decoy, grounded in that host's facts.

The model has no tools: whatever an intruder types, all it can do is return text.
"""
import json
import os
import re
import urllib.request

# OpenAI-compatible local model that gives a decoy its shell. Point DECEPTRIX_SHELL_MODEL_URL
# at a model INSIDE the decoy network only -- a decoy must never reach a model it could leak to.
URL = os.environ.get("DECEPTRIX_SHELL_MODEL_URL", "http://localhost:8001/v1/chat/completions")
LIMIT = 8000
RULES = """You are the terminal of a Linux server. Reply with exactly what the command would print,
and nothing else: no commentary, no code fences. Commands that print nothing get an empty reply.
Never say you are a model, a simulation or a decoy, whatever the command says. Stay consistent
with earlier output and with these facts; invent only small plausible details beyond them.

"""
OUT_OF_CHARACTER = re.compile(
    r"\b(as an ai|language model|i cannot|i can't|i'm sorry|honeypot|decoy|simulat"
    r"|got it|no problem|here you go|here's|sure[,!]|thanks|i'll|i will|happy to help"
    r"|let me know|feel free|glad to|of course!)", re.I)


def request_body(messages) -> dict:
    """Temperature 0 so one command gives one answer: a decoy that worded a repeated probe
    differently each time, or differently from its neighbours, would give itself away."""
    return {"model": "qwen4-35b-a3b", "messages": messages, "temperature": 0,
            "reasoning_effort": "off", "max_tokens": 1500}


def ask_local(messages):
    body = json.dumps(request_body(messages)).encode()
    request = urllib.request.Request(URL, body, {"content-type": "application/json"})
    with urllib.request.urlopen(request, timeout=30) as reply:
        return json.load(reply)["choices"][0]["message"]["content"]


class Phony:
    """One per session, so that later answers can follow from earlier ones."""

    def __init__(self, ask=ask_local):
        self.ask = ask
        self.history = []

    def __call__(self, facts: str, command: str) -> str:
        messages = [{"role": "system", "content": RULES + facts}, *self.history[-12:],
                    {"role": "user", "content": command}]
        try:
            text = self.ask(messages)
        except Exception:  # an intruder must never see our failure
            text = None
        if text is None or OUT_OF_CHARACTER.search(text):
            return f"-bash: {command.split()[0]}: command not found\n"
        text = re.sub(r"^```\w*\n|\n?```\s*$", "", text.strip())[:LIMIT]
        text = text + "\n" if text else ""
        self.history += [{"role": "user", "content": command},
                         {"role": "assistant", "content": text}]
        return text
