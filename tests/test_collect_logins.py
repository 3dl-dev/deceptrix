"""The collector runs on a real person's computer. It may say when and how often, and nothing else."""
import json
import re
import sqlite3
import subprocess
import sys
from pathlib import Path

SCRIPT = Path(__file__).parent.parent / "tools/collect/logins.py"
SAMPLE = json.loads((Path(__file__).parent / "data/edge_login_sample.json").read_text())
NOW = 13442900000000000


def browser(root, where, rows):
    folder = root / where / "User Data/Default"
    folder.mkdir(parents=True)
    db = sqlite3.connect(folder / "Login Data")
    for statement in SAMPLE["schema"]:
        db.execute(statement)
    for i, (created, last, uses, never) in enumerate(rows):
        db.execute("insert into logins(origin_url,username_element,username_value,password_element,password_value,signon_realm,"
                   "date_created,blacklisted_by_user,scheme,times_used,date_last_used) values(?,?,?,?,?,?,?,?,0,?,?)",
                   (f"https://secret-site{i}.example/", "u", "private-name", "p", b"v10hidden", "https://secret.example/",
                    created, never, uses, last))
    db.commit()
    db.close()
    return folder / "Login Data"


def run(root):
    return subprocess.run([sys.executable, "-I", SCRIPT, str(root), str(NOW)], capture_output=True, text=True, check=True)


def test_it_says_only_when_and_how_often(tmp_path):
    hour = 3600 * 10**6
    file = browser(tmp_path, "Microsoft/Edge", [(NOW - 50 * hour, NOW - 2 * hour, 7, 0), (NOW - 90 * hour, 0, 0, 0),
                                                (NOW - 10 * hour, 0, 0, 1)])
    before = file.read_bytes()
    out = run(tmp_path)
    said = json.loads(out.stdout)
    assert said == [{"browser": 1, "logins": [[2.0, 50.0, 7], [None, 90.0, 0]]}]
    assert not re.search(r"[A-Za-z]", out.stdout.replace("browser", "").replace("logins", "").replace("null", ""))
    for text in (out.stdout, out.stderr):
        assert not re.search("secret|private|hidden|example|Edge|Default", text)
    assert file.read_bytes() == before and [p.name for p in file.parent.iterdir()] == ["Login Data"]


def test_it_reads_a_file_the_browser_has_locked(tmp_path):
    file = browser(tmp_path, "Google/Chrome", [(NOW - 10**10, NOW - 10**9, 3, 0)])
    held = sqlite3.connect(file)
    held.execute("begin exclusive")
    assert len(json.loads(run(tmp_path).stdout)[0]["logins"]) == 1


def test_it_asks_the_file_for_nothing_else():
    source = SCRIPT.read_text()
    assert re.findall(r"select .*? from \w+[^\"]*", source, re.I) == [
        "select date_last_used, date_created, times_used from logins where blacklisted_by_user = 0"]
    assert not re.search(r"\b(socket|urllib|http|requests|shutil|copy)\b", source.split('"""', 2)[2])


def test_finding_nothing_says_why(tmp_path):
    assert "0 browsers, 0 password files, 0 of them empty" in run(tmp_path).stderr
    browser(tmp_path, "Microsoft/Edge", [])
    browser(tmp_path, "Google/Chrome", [(NOW - 10**10, NOW - 10**9, 3, 0)])
    out = run(tmp_path)
    assert "2 browsers, 2 password files, 1 of them empty" in out.stderr and not re.search("Edge|Chrome", out.stderr)
