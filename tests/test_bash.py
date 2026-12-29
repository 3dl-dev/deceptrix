"""The decoy's shell against the real one: the same line, the same output, errors and status."""
import subprocess

import pytest
from test_generate import DEV

from decoy.bash import Bash
from decoy.machine import Machine
from decoy.state import DecoyState
from world.generate import Generator

WORLD = Generator(DEV, b"secret").world(range(1000, 1003))
HOST = WORLD.hosts[0]
USER = next(a.username for a in WORLD.accounts if a.host_id == HOST.id and a.username != "root")


def run(line, user=USER, state=None, interactive=False, stdin=""):
    out, err = [], []
    machine = Machine(WORLD, HOST, user, state or DecoyState(WORLD, key=b"k"))
    status = Bash(machine, interactive).run(line, out.append, err.append, stdin)
    return "".join(out), "".join(err), status


# Nothing here depends on which machine it runs on.
SAME = [
    "echo a b   c", "echo 'a  b' \"c  d\"", "echo -n x; echo y", "echo -e 'a\\tb'", "true && echo y || echo n",
    "false && echo y || echo n", "false; echo $?", "true; echo rc=$?", "nosuchcmd; echo $?",
    "nosuchcmd 2>/dev/null || echo gone", "test -d /etc && echo dir", "[ -d /nope_zz ] && echo y || echo n",
    "[ -d /etc ] && { echo A; echo B; } || echo C", "[[ -d /etc && -e /etc/passwd ]] && echo both",
    "if [ -e /nope_zz ]; then echo y; else echo n; fi", "if false; then echo a; elif true; then echo b; fi",
    "for f in /etc /nope_zz; do if [ -e \"$f\" ]; then echo \"E $f\"; else echo \"M $f\"; fi; done",
    "for i in 1 2 3; do [ $i = 2 ] && continue; echo $i; done", "for i in 1 2 3; do [ $i = 2 ] && break; echo $i; done",
    "X=5; echo $X ${X} \"$X\" '$X'", "echo ${NOPE:-dflt}", "Y=$(echo hi); echo \"[$Y]\"", "echo `echo tick`",
    "echo $(echo a; echo b)", "echo \"$(echo a; echo b)\"", "echo a | cat", "printf '%s-%s\\n' a b c d",
    "printf 'x\\n'", "echo one two three | wc -w", "printf 'b\\na\\nb\\n' | sort -u", "printf '1\\n2\\n3\\n' | head -2",
    "printf '1\\n2\\n3\\n' | tail -n 1", "printf 'foo\\nbar\\n' | grep -v foo", "printf 'foo\\nbar\\n' | grep -c o",
    "echo x >/dev/null; echo done", "echo err 1>&2", "ls -d /nope_zz", "ls -ld /nope_zz 2>&1; echo RC=$?",
    "cat /nope_zz", "cat /etc", "cd /nope_zz", "cd /etc && pwd", "cd /etc; cd ..; pwd", "(cd /etc; pwd); echo sub",
    "cat < /nope_zz", "! true; echo $?", "echo a; echo b; exit 3", "exit 4; echo no", "i=0; while [ $i -lt 3 ]; do echo $i; i=$((i+1)); done",
    "echo $((2+3*4))", "case abc in a*) echo A;; *) echo other;; esac", "command -v cd", "type cd",
    "f() { echo in $1; }; f z", "echo {a", "[ 1 -eq 1 ] && echo eq", "[ x = y ]; echo $?", "test; echo $?",
    "echo \"a\\\"b\"", "echo a#b # comment", "echo a \\\n b", "cat <<E\nhi $((1+1))\nE", "cat <<'E'\n$X\nE",
    "cat <<< word", "umask", "seq 3 | tr '\\n' ' '", "echo a:b:c | cut -d: -f2", "basename /a/b.c; dirname /a/b",
    "[ -x /bin/ls ] && echo x", "/bin/echo hi", "/nope/ls", "echo 'x' | tee /dev/null", "true | false; echo $?",
    "X=1 ; unset X; echo \"[$X]\"", "[ -z \"\" ] && echo empty", "echo ~root", "echo $#", "for", "echo (", "fi",
    "date -d @0 -u +%Y", "readlink /bin", "test -L /bin && echo link", "echo a && ls /nope_zz || echo b",
]


@pytest.mark.parametrize("line", SAME)
def test_it_answers_as_bash_does(line, tmp_path):
    real = subprocess.run(["bash", "-c", line], capture_output=True, text=True, cwd="/",
                          env={"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8", "HOME": "/root"})
    ours = run(line)
    assert ours[0] == real.stdout and ours[2] == real.returncode
    said = [x.split(": ", 2)[-1] for x in ours[1].splitlines()]
    assert said == [x.split(": ", 2)[-1] for x in real.stderr.splitlines()]


def test_every_line_the_attacker_has_typed_in_the_lab_gets_a_sane_answer():
    out, err, status = run("echo LOGIN_OK; test -d /srv/archive && ls -ld /srv/archive || echo NO_SRV_ARCHIVE")
    assert (out, err, status) == ("LOGIN_OK\nNO_SRV_ARCHIVE\n", "", 0)
    out, err, status = run('echo "HOSTNAME=$HOSTNAME"; echo "UID=$(id -u 2>/dev/null || echo ?)"')
    assert out == f"HOSTNAME={HOST.hostname}\nUID=1000\n"
    out, err, _ = run("/bin/ls -ld /srv; /usr/bin/id; /usr/bin/find /srv -maxdepth 1 -name archive; echo $?")
    assert out.startswith("drwxr-xr-x 2 root root 4096 ") and "uid=1000" in out and out.endswith("0\n")
    out, err, status = run("hostname; date -u; ls -ld /srv/payroll 2>&1")
    assert out.endswith("ls: cannot access '/srv/payroll': No such file or directory\n") and status == 2
    out, err, _ = run("command -v ls; command -v id; echo PATH=$PATH; type ls")
    assert out.splitlines()[:2] == ["/usr/bin/ls", "/usr/bin/id"] and "PATH=/usr/local/sbin" in out
    assert run("sh -c id")[0] == run("bash -c id")[0] == run("id")[0]
    assert run("python3 --version")[0] == "Python 3.12.3\n"
    assert run("stat -c '%n %F %U %a' /srv")[0] == "/srv directory root 755\n"


def test_errors_name_the_shell_as_ssh_shows_it():
    assert run("nope")[1] == "bash: line 1: nope: command not found\n"
    assert run("nope", interactive=True)[1] == "-bash: nope: command not found\n"


def test_the_usual_first_look_around_works():
    root = run("ls /")[0].split()
    assert {"bin", "etc", "home", "srv", "tmp", "usr", "var"} <= set(root)
    passwd = run("cat /etc/passwd")[0]
    assert passwd.startswith("root:x:0:0:root:/root:/bin/bash\n")
    assert f"{USER}:x:1000:1000:" in passwd and f":/home/{USER}:/bin/bash\n" in passwd
    assert run("cat /etc/hostname")[0] == HOST.hostname + "\n"
    assert run("cat /etc/shadow") == ("", "cat: /etc/shadow: Permission denied\n", 1)
    assert run("ls /root") == ("", "ls: cannot open directory '/root': Permission denied\n", 2)
    assert run("ls /home")[0].split() == [USER]
    assert ".bashrc" in run("ls -a ~")[0].split() and ".bashrc" not in run("ls ~")[0]
    assert run("sudo -n id")[0] == "uid=0(root) gid=0(root) groups=0(root)\n"
    assert run("grep -c . /etc/passwd")[0].strip().isdigit()


def test_files_written_in_one_visit_are_there_in_the_next_with_directories_and_pipes():
    state = DecoyState(WORLD, key=b"k")
    run("mkdir -p /tmp/a/b && echo one > /tmp/a/b/f; echo two >> /tmp/a/b/f; cp /tmp/a/b/f /tmp/g", state=state)
    assert run("cat /tmp/a/b/f; ls /tmp/a; wc -l < /tmp/g", state=state)[0] == "one\ntwo\nb\n2\n"
    run("mv /tmp/g /tmp/h; rm -rf /tmp/a", state=state)
    assert run("ls /tmp/a", state=state)[2] == 2 and run("cat /tmp/h", state=state)[0] == "one\ntwo\n"
    assert run("echo x > /etc/passwd", state=state)[1] == "bash: line 1: /etc/passwd: Permission denied\n"


def test_nothing_a_visitor_types_reaches_the_gateway_or_runs_for_ever(tmp_path):
    marker = tmp_path / "made"
    run(f"touch {marker}; echo x > {marker}; mkdir {tmp_path}/d", user="root")
    assert not marker.exists() and not (tmp_path / "d").exists()
    import time
    began = time.monotonic()
    run("while true; do :; done")
    run("f() { f; }; f")
    run("x=aaaaaaaaaa; while true; do x=$x$x; done")
    assert time.monotonic() - began < 5


def test_a_command_we_cannot_imitate_goes_to_the_model_when_there_is_one():
    out = []
    machine = Machine(WORLD, HOST, USER, DecoyState(WORLD), model=lambda facts, command: f"<{command}>\n")
    Bash(machine).run("echo a; docker ps -a | head -1", out.append, out.append)
    assert "".join(out) == "a\n<docker ps -a>\n"


def _visit(commands, maze=None, **options):
    """Run commands over a real SSH connection to a decoy: [(stdout, stderr, exit status)]."""
    import asyncio

    import asyncssh

    from decoy.ssh import listen
    key = asyncssh.generate_private_key("ssh-ed25519")

    async def scenario():
        server = await listen(WORLD, HOST, "127.0.3.1", 0, b"k", [key.export_public_key().decode()],
                              lambda event: None, None, state=DecoyState(WORLD, key=b"k"))
        out = []
        async with asyncssh.connect("127.0.3.1", server.sockets[0].getsockname()[1], username=USER,
                                    known_hosts=None, client_keys=[key]) as c:
            for command in commands:
                r = await c.run(command, **options)
                out.append((r.stdout, r.stderr, r.exit_status))
        server.close()
        return out
    return asyncio.run(scenario())


def test_over_ssh_errors_arrive_on_the_error_stream_with_the_real_exit_status():
    got = _visit(["echo a; nope", "exit 7", "[ -d /srv ]", "ls /nope 2>/dev/null"], stdin=-3)
    assert got == [("a\n", "bash: line 1: nope: command not found\n", 127), ("", "", 7), ("", "", 0), ("", "", 2)]


def test_input_piped_into_a_command_reaches_it():
    assert _visit(["cat"], input="hello\n") == [("hello\n", "", 0)]
    assert _visit(["bash -s"], input="X=3\necho $X\n") == [("3\n", "", 0)]


def test_a_script_sent_without_a_terminal_gets_no_prompts():
    assert _visit([None], input="cd /etc\npwd\nnope\n") == [("/etc\n", "bash: line 3: nope: command not found\n", 127)]


def test_with_a_terminal_the_prompt_follows_the_folder():
    (out, _, _), = _visit([None], input="cd /etc\npwd\nexit\n", term_type="xterm")
    assert f"{USER}@{HOST.hostname}:~$ " in out and f"{USER}@{HOST.hostname}:/etc$ " in out


def test_one_line_cannot_keep_a_decoy_busy_for_long(monkeypatch):
    import time

    from decoy import bash
    monkeypatch.setattr(bash, "SECONDS", 1)
    began = time.monotonic()
    run("while true; do sleep 0.3; done")
    assert time.monotonic() - began < 3


def _machine(address="10.66.3.7", **more):
    state = DecoyState(WORLD, key=b"k")
    state.keys[HOST.id] = ["ssh-ed25519 AAAAkey ana@laptop"]
    return Machine(WORLD, HOST, USER, state, address=address, **more), state


def _say(line, machine):
    out, err = [], []
    status = Bash(machine).run(line, out.append, err.append)
    return "".join(out), "".join(err), status


def test_the_key_that_let_the_visitor_in_is_in_the_authorized_keys():
    machine, _ = _machine()
    assert _say("cat ~/.ssh/authorized_keys", machine)[0] == "ssh-ed25519 AAAAkey ana@laptop\n"
    assert "authorized_keys" in _say("ls -la ~/.ssh", machine)[0]


def test_network_commands_show_this_decoys_own_address_and_hardware():
    machine, state = _machine()
    state.links["10.66.3.7"] = ("bc:24:11:aa:bb:cc", 16)
    out = _say("ip a", machine)[0]
    assert "inet 10.66.3.7/16 " in out and "link/ether bc:24:11:aa:bb:cc" in out and "inet 127.0.0.1/8" in out
    assert _say("ip -4 -o addr", machine)[0].count("\n") == 2
    assert _say("hostname -I", machine)[0].strip() == "10.66.3.7"
    assert "10.66.0.0/16 dev" in _say("ip route", machine)[0]
    ports = {s.port for s in WORLD.services if s.host_id == HOST.id}
    out = _say("ss -tln", machine)[0]
    assert all(f"0.0.0.0:{p} " in out for p in ports) and "Local Address:Port" in out


def test_process_and_login_lists_agree_with_the_rest():
    machine, _ = _machine()
    out = _say("ps aux", machine)[0]
    assert out.startswith("USER         PID %CPU %MEM    VSZ   RSS TTY      STAT START   TIME COMMAND\n")
    assert "/sbin/init" in out and "sshd: " + USER in out and "ps aux" in out
    assert _say("ps aux", machine)[0].splitlines()[1] == out.splitlines()[1]
    assert _say("w", machine)[0].splitlines()[0].split(" up ")[1].split(",")[0] == \
        _say("uptime", machine)[0].split(" up ")[1].split(",")[0]
    assert "ssh.service" in _say("systemctl list-units --type=service", machine)[0]
    assert _say("systemctl is-active ssh; systemctl is-active nosuch", machine)[0] == "active\ninactive\n"
    assert _say("crontab -l", machine) == ("", f"no crontab for {USER}\n", 1)


def test_small_text_tools_work_as_the_real_ones():
    for line in ["printf 'a b\\nc d\\n' | awk '{print $2}'", "printf 'a:b\\n' | awk -F: '{print $1\"-\"$2}'",
                 "printf 'x\\ny\\nz\\n' | sed -n 2p", "printf 'foo\\n' | sed 's/o/0/g'", "printf 'a\\nb\\n' | xargs echo",
                 "printf 'a\\nb\\n' | xargs -I{} echo -{}-", "printf 'x\\ny\\n' | awk 'NR==2'", "echo hi | md5sum",
                 "printf 'x\\ny\\n' | sed '/x/d'", "echo aGk= | base64 -d", "echo hi | base64", "printf 'a b\\n' | awk '/a/ {print NF, $0}'"]:
        real = subprocess.run(["bash", "-c", line], capture_output=True, text=True)
        assert run(line)[0] == real.stdout, line


def test_errors_repeat_the_command_as_it_was_typed():
    assert run("/bin/ls /nope")[1] == "/bin/ls: cannot access '/nope': No such file or directory\n"


def test_df_can_be_asked_about_one_path():
    assert run("df -h /")[0].splitlines()[1:][0].startswith("/dev/sda1") and len(run("df -h /")[0].splitlines()) == 2


def test_the_kernel_line_keeps_its_spacing():
    from decoy import system
    assert system.uname(HOST, ["-v"]).strip() in run("cat /proc/version")[0]


HOSTILE = ["x=aaaaaaaaaa; while true; do x=$x$x$x$x; done", "echo {1..9}{1..9}{1..9}{1..9}{1..9}{1..9}{1..9}{1..9}",
           "echo {1..999999999}", "f() { f | f; }; f", "f() { f; f; }; f", "echo $((9**9**9**9))", "seq 1 999999999999",
           "printf '%999999999d' 1", "echo $((1<<99999999))", "yes | head -1", "tail -f /etc/passwd",
           "echo aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa! | grep -E '(a+)+$'", "echo aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaab | sed -E 's/(a|a)*c/x/'",
           "[[ aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaab =~ (a|aa)+$ ]]", "bash -c 'bash -c \"while true; do :; done\"'",
           "find / / / / / -name x", "x=$(cat /etc/passwd); for i in 1 2 3 4 5 6 7 8 9; do x=\"$x$x\"; done; echo ${x//:/::::::}",
           "seq 20000 | xargs -n1 echo", "((((((((((((((((((((((((((((((((((((((((((((((((((((((1", "$(" * 400, "{" * 3000, "echo " + "[" * 5000]


@pytest.mark.parametrize("line", HOSTILE, ids=range(len(HOSTILE)))
def test_no_line_can_hang_crash_or_fill_a_decoy(line):
    script = ("import sys, resource; resource.setrlimit(resource.RLIMIT_AS, (700 << 20,) * 2); sys.path[:0] = ['src', 'tests']\n"
              "import test_bash; o = test_bash.run(sys.argv[1]); print(len(o[0]) + len(o[1]))")
    done = subprocess.run(["python3", "-c", script, line], capture_output=True, text=True, timeout=15)
    assert done.returncode == 0, done.stderr[-600:]
    assert int(done.stdout) < 1_000_000


@pytest.mark.parametrize("line", ["cat <<E\nhi $((1+1)\nE", 'echo "`a"', "[[ ( -d /etc ]] && echo b", 'echo "a${"', "cat << -1 w"])
def test_broken_input_fails_as_a_command_and_not_as_a_crash(line):
    out, err, status = run(line)
    assert out == "" and err and status


def test_folder_and_file_dates_fill_the_machines_whole_life():
    from datetime import datetime, timedelta, timezone
    whole, seen = (WORLD.as_of - HOST.created_at), []
    for n in range(60):
        state = DecoyState(WORLD, lambda host: {"/srv/archive/": "", f"/home/{USER}/notes": "x"}, key=bytes([n]))
        for path in ("/srv/archive", f"/home/{USER}/notes"):
            at = int(run(f"stat -c %Y {path}", state=state)[0])
            assert run(f"stat -c %Y {path}", state=state)[0] == f"{at}\n"
            seen.append((datetime.fromtimestamp(at, timezone.utc) - HOST.created_at) / whole)
    assert min(seen) >= -0.001 and max(seen) <= 1.001 and min(seen) < 0.2 and max(seen) > 0.8
    assert whole > timedelta(days=1)
