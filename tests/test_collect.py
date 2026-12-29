import json

from world.collect import collect

T0, T1 = 1_600_000_000, 1_700_000_000


def fake_machine(tmp_path):
    def write(path, text):
        p = tmp_path / path
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)

    write("etc/hostname", "build01\n")
    write("etc/os-release", 'ID=ubuntu\nVERSION_ID="24.04"\n')
    write("etc/passwd",
          "root:x:0:0:root:/root:/bin/bash\n"
          "daemon:x:1:1::/usr/sbin:/usr/sbin/nologin\n"
          "ana:x:1000:1000::/home/ana:/bin/bash\n"
          "nobody:x:65534:65534::/nonexistent:/usr/sbin/nologin\n")
    write("home/ana/notes.txt", "TOPSECRET-CONTENT")
    write("home/ana/.cache/junk", "x")
    write("home/ana/.ssh/id_ed25519", "PRIVATE-KEY-MATERIAL")
    write("home/ana/.ssh/authorized_keys",
          "# comment\nssh-ed25519 AAAAKEYMATERIAL a@b\nssh-rsa BBBB c@d\n")
    return tmp_path


def run(args):
    if args[0] == "stat":
        return "".join(f"{T0} {T1} {path}\n" for path in args[args.index("--") + 1:])
    if args[0] == "ss":
        return ('LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:(("sshd",pid=1,fd=3))\n'
                'LISTEN 0 128 [::]:22 [::]:* users:(("sshd",pid=1,fd=4))\n'
                'LISTEN 0 128 127.0.0.1:631 0.0.0.0:* users:(("cupsd",pid=2,fd=3))\n')
    if args[0] == "dpkg-query":
        return "openssh-server 1:9.6p1\n"
    if args[0] == "last":
        return ("ana pts/0 10.0.0.5 2023-11-14T22:13:20+00:00 - 2023-11-14T23:00:00+00:00 (00:46)\n"
                "reboot system boot 6.8.0 2023-11-01T00:00:00+00:00 still running\n"
                "\nwtmp begins 2023-11-01T00:00:00+00:00\n")
    if args[0] == "uname":
        return {"-r": "6.8.0-51-generic\n",
                "-v": "#52-Ubuntu SMP PREEMPT_DYNAMIC Thu Dec  5 13:09:44 UTC 2024\n"}.get(args[1], "")
    return ""


def test_collects_identity_accounts_and_network_services(tmp_path):
    got = collect(fake_machine(tmp_path), run)
    assert got["hostname"] == "build01"
    assert got["os"] == "ubuntu-24.04"
    assert got["created_at"] == T0
    assert [a["username"] for a in got["accounts"]] == ["root", "ana"]
    # one per port; loopback-only listeners are invisible to an intruder
    assert got["services"] == [
        {"name": "sshd", "port": 22, "version": "1:9.6p1", "installed_at": T1}]


def test_files_logins_and_key_counts(tmp_path):
    got = collect(fake_machine(tmp_path), run)
    assert got["files"] == [{"path": "/home/ana/notes.txt", "owner": "ana",
                             "created_at": T0, "modified_at": T1}]
    assert got["logins"] == [{"username": "ana", "at": 1_700_000_000}]
    assert got["authorized_keys"] == [{"username": "ana", "count": 2, "modified_at": T1}]


def test_collects_the_running_kernel(tmp_path):
    got = collect(fake_machine(tmp_path), run)
    assert got["kernel"] == "6.8.0-51-generic"
    assert got["kernel_build"] == "#52-Ubuntu SMP PREEMPT_DYNAMIC Thu Dec  5 13:09:44 UTC 2024"


def test_never_reads_secrets_or_contents(tmp_path):
    text = json.dumps(collect(fake_machine(tmp_path), run))
    for secret in ("TOPSECRET", "PRIVATE-KEY", "KEYMATERIAL", "id_ed25519"):
        assert secret not in text


def test_a_socket_held_by_systemd_is_named_after_the_service(tmp_path):
    def activated(args):
        if args[0] == "ss":
            return ('LISTEN 0 4096 0.0.0.0:22 0.0.0.0:* '
                    'users:(("systemd",pid=1,fd=99),("sshd",pid=9,fd=3))\n'
                    'LISTEN 0 4096 [::]:22 [::]:* users:(("systemd",pid=1,fd=100))\n')
        return run(args)

    got = collect(fake_machine(tmp_path), activated)
    assert [(s["name"], s["version"]) for s in got["services"]] == [("sshd", "1:9.6p1")]


def test_systemd_holding_port_22_alone_is_still_ssh(tmp_path):
    def idle(args):
        if args[0] == "ss":
            return 'LISTEN 0 4096 *:22 *:* users:(("systemd",pid=1,fd=99))\n'
        return run(args)

    assert collect(fake_machine(tmp_path), idle)["services"][0]["name"] == "sshd"
