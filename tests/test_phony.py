from decoy.phony import Phony


def test_the_model_is_told_the_hosts_facts_and_the_command_as_data():
    seen = []
    phony = Phony(lambda messages: seen.append(messages) or "active\n")
    assert phony("hostname: web-a\n", "systemctl is-active nginx") == "active\n"
    system, user = seen[0]
    assert "hostname: web-a" in system["content"]
    assert user == {"role": "user", "content": "systemctl is-active nginx"}


def test_history_keeps_answers_consistent_within_a_session():
    seen = []
    phony = Phony(lambda messages: seen.append(list(messages)) or "ok\n")
    phony("f", "touch a")
    phony("f", "ls")
    assert [m["content"] for m in seen[1][1:]] == ["touch a", "ok\n", "ls"]


def test_replies_that_break_character_or_fail_look_like_a_shell_error():
    def broken(messages):
        raise TimeoutError

    assert Phony(broken)("f", "nmap -sn x") == "-bash: nmap: command not found\n"
    talk = Phony(lambda m: "As an AI language model, I cannot run commands.")
    assert talk("f", "rm -rf /") == "-bash: rm: command not found\n"


def test_output_is_trimmed_of_code_fences_and_bounded():
    assert Phony(lambda m: "```\nroot\n```")("f", "id -un") == "root\n"
    assert len(Phony(lambda m: "x" * 100_000)("f", "cat big")) <= 8001
