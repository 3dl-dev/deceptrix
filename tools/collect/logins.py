"""Run on your own Windows computer, from WSL. For each password saved in Edge, Chrome or Brave it prints
three numbers: hours since last used, hours since saved, and times used. No site, name or password is
read. Nothing is copied, changed or sent: it only prints."""
import json
import sqlite3
import subprocess
import sys
import time
from pathlib import Path

BROWSERS = ("Microsoft/Edge", "Google/Chrome", "BraveSoftware/Brave-Browser")
HOUR = 3600 * 10**6


def own_folder():
    """The settings folder of the Windows account that is logged in; nobody else's."""
    said = subprocess.run(["cmd.exe", "/c", "echo %LOCALAPPDATA%"], capture_output=True, text=True, cwd="/mnt/c").stdout
    return Path(subprocess.run(["wslpath", said.strip()], capture_output=True, text=True, check=True).stdout.strip())


def main():
    root = Path(sys.argv[1]) if len(sys.argv) > 1 else own_folder()
    now = int(sys.argv[2]) if len(sys.argv) > 2 else round((time.time() + 11644473600) * 10**6)
    out, unread, empty = [], 0, 0
    files = sorted(f for b in BROWSERS for f in (root / b / "User Data").glob("*/Login Data*")
                   if f.name in ("Login Data", "Login Data For Account"))
    for file in files:
        try:
            # immutable: take no lock and leave no file behind, even while the browser is open
            db = sqlite3.connect(file.as_uri() + "?mode=ro&immutable=1", uri=True)
            rows = db.execute("select date_last_used, date_created, times_used from logins where blacklisted_by_user = 0").fetchall()
            db.close()
        except sqlite3.Error:
            unread += 1
            continue
        empty += not rows
        if rows:
            logins = [[round((now - last) / HOUR, 1) if last else None, round((now - saved) / HOUR, 1), uses]
                      for last, saved, uses in rows]
            out.append({"browser": len(out) + 1, "logins": sorted(logins, key=lambda x: x[1])})
    print(json.dumps(out))
    print(f"{sum(len(x['logins']) for x in out)} saved passwords in {len(out)} places; {unread} could not be read",
          file=sys.stderr)
    found = sum((root / b / "User Data").is_dir() for b in BROWSERS)
    print(f"looked in {found} browsers, {len(files)} password files, {empty} of them empty", file=sys.stderr)


main()
