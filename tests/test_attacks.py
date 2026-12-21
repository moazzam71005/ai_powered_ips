"""The attack scripts' safety guard, the attack profiles and the runner. No root needed."""
import json
import os
import subprocess
import sys

import pytest

from attacks import guard, profiles, run, wordlists
from attacks.guard import LabGuardError, assert_in_lab
from attacks.run import RunResult, ToolMissingError, run_command
from lab.config import SERVER

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def in_namespace(monkeypatch, name):
    monkeypatch.setattr(guard, "current_netns", lambda: name)


# ---- guard -----------------------------------------------------------------

def test_current_netns_is_none_on_the_host():
    assert guard.current_netns() is None


def test_guard_refuses_host_shell(monkeypatch):
    in_namespace(monkeypatch, None)
    with pytest.raises(LabGuardError, match="lab"):
        assert_in_lab(SERVER)


def test_guard_refuses_ips_namespace(monkeypatch):
    in_namespace(monkeypatch, "aips-ips")
    with pytest.raises(LabGuardError):
        assert_in_lab(SERVER)


@pytest.mark.parametrize("target", ["8.8.8.8", "192.168.1.1", "10.0.1.20", "localhost", "10.0.2.0/24", ""])
def test_guard_refuses_bad_targets(monkeypatch, target):
    in_namespace(monkeypatch, "aips-att")
    with pytest.raises(LabGuardError):
        assert_in_lab(target)


@pytest.mark.parametrize("namespace", ["aips-att", "aips-usr"])
def test_guard_allows_lab_machines_to_reach_the_server(monkeypatch, namespace):
    in_namespace(monkeypatch, namespace)
    assert_in_lab(SERVER)


# ---- profiles --------------------------------------------------------------

ATTACKS = ("portscan", "synflood", "bruteforce", "httpflood")
ALL_PROFILES = [(label, name) for label in ATTACKS for name in profiles.names(label)]


@pytest.mark.parametrize("label,name", ALL_PROFILES)
def test_profile_argv_starts_with_tool_and_names_the_target(label, name):
    profile = profiles.get(label, name)
    argv = profile.argv(SERVER, 30)
    assert argv[0] == profile.tool and any(SERVER in item for item in argv)
    assert all(isinstance(item, str) for item in argv)
    if label in ("portscan", "synflood"):
        assert argv[-1] == SERVER


@pytest.mark.parametrize("label", ATTACKS)
def test_each_label_has_enough_profiles(label):
    assert len(profiles.names(label)) >= 4


def test_portscan_commands_are_as_planned():
    argv = {name: profiles.get("portscan", name).argv(SERVER, 30) for name in profiles.names("portscan")}
    assert argv == {
        "syn_default": ["nmap", "-n", "-Pn", "-sS", "-T4", "-p1-1024", SERVER],
        "syn_fast": ["nmap", "-n", "-Pn", "-sS", "--max-rate", "3000", "-p-", SERVER],
        "syn_slow": ["nmap", "-n", "-Pn", "-sS", "--max-rate", "60", "-p1-2000", SERVER],
        "connect": ["nmap", "-n", "-sT", "--max-rate", "500", "-p1-2000", SERVER],
        "xmas": ["nmap", "-n", "-Pn", "-sX", "--max-rate", "500", "-p1-2000", SERVER],
        "udp": ["nmap", "-n", "-Pn", "-sU", "--max-rate", "300", "--max-retries", "1", "-p1-1000", SERVER],
    }


@pytest.mark.parametrize("name,interval,count", [
    ("hping_500", "u2000", "15000"), ("hping_2000", "u500", "60000"), ("hping_8000", "u125", "240000")])
def test_hping_count_matches_rate_times_duration(name, interval, count):
    assert profiles.get("synflood", name).argv(SERVER, 30) == [
        "hping3", "-S", "-p", "80", "-i", interval, "-c", count, SERVER]


def test_closed_port_flood_targets_port_81():
    argv = profiles.get("synflood", "hping_closed_port").argv(SERVER, 30)
    assert argv[argv.index("-p") + 1] == "81"


def test_nping_flood_command():
    assert profiles.get("synflood", "nping_5000").argv(SERVER, 30) == [
        "nping", "--tcp", "--flags", "syn", "-p", "80", "--rate", "5000", "-c", "150000",
        "-H", "-N", SERVER]


def test_only_halfopen_suppresses_rst():
    assert {p.name for p in profiles.PROFILES.values() if p.suppress_rst} == {"hping_halfopen"}


def test_unknown_profile_is_a_key_error():
    with pytest.raises(KeyError):
        profiles.get("portscan", "nope")


P = str(wordlists.DEFAULT_DIR / "passwords.txt")
U = str(wordlists.DEFAULT_DIR / "users.txt")
H = str(wordlists.DEFAULT_DIR / "passwords_hit.txt")


def test_bruteforce_commands_are_as_planned():
    argv = {name: profiles.get("bruteforce", name).argv(SERVER, 30) for name in profiles.names("bruteforce")}
    assert argv == {
        "ssh_t1": ["hydra", "-I", "-t", "1", "-l", "labuser", "-P", P, f"ssh://{SERVER}"],
        "ssh_t4": ["hydra", "-I", "-t", "4", "-l", "labuser", "-P", P, f"ssh://{SERVER}"],
        "ssh_t16": ["hydra", "-I", "-t", "16", "-l", "labuser", "-P", P, f"ssh://{SERVER}"],
        "ssh_users_t6": ["hydra", "-I", "-t", "6", "-L", U, "-P", P, f"ssh://{SERVER}"],
        "ssh_hit_t4": ["hydra", "-I", "-t", "4", "-l", "labuser", "-P", H, f"ssh://{SERVER}"],
        "http_form_t8": ["hydra", "-I", "-t", "8", "-l", "labuser", "-P", P, SERVER, "http-post-form",
                         "/login:username=^USER^&password=^PASS^:F=Invalid"],
    }


def test_httpflood_commands_are_as_planned():
    argv = {name: profiles.get("httpflood", name).argv(SERVER, 30) for name in profiles.names("httpflood")}
    assert argv == {
        "ab_c10": ["ab", "-r", "-n", "10000000", "-t", "30", "-c", "10", f"http://{SERVER}/"],
        "ab_c50": ["ab", "-r", "-n", "10000000", "-t", "30", "-c", "50", f"http://{SERVER}/"],
        "ab_c200": ["ab", "-r", "-n", "10000000", "-t", "30", "-c", "200", f"http://{SERVER}/"],
        "ab_keepalive_c20": ["ab", "-r", "-k", "-n", "10000000", "-t", "30", "-c", "20", f"http://{SERVER}/"],
        "ab_search_c50": ["ab", "-r", "-n", "10000000", "-t", "30", "-c", "50", f"http://{SERVER}/search?q=flood"],
        "ab_page_c100": ["ab", "-r", "-n", "10000000", "-t", "30", "-c", "100", f"http://{SERVER}/page/3"],
    }


# ---- wordlists -------------------------------------------------------------

def test_wordlists_are_deterministic_and_the_right_password_is_only_in_the_hit_list(tmp_path):
    first = wordlists.ensure(tmp_path)
    contents = {name: path.read_bytes() for name, path in first._asdict().items()}
    second = wordlists.ensure(tmp_path)
    assert contents == {name: path.read_bytes() for name, path in second._asdict().items()}
    passwords = first.passwords.read_text().splitlines()
    assert len(passwords) == 2000 and len(set(passwords)) == 2000 and "labpass" not in passwords
    hit = first.passwords_hit.read_text().splitlines()
    assert hit[299] == "labpass" and len(hit) == 2001   # found on try 300
    assert "labuser" in first.users.read_text().splitlines() and len(first.users.read_text().splitlines()) == 10


def test_wordlist_paths_need_no_files():
    paths = wordlists.paths()
    assert str(paths.passwords) == P and str(paths.users) == U and str(paths.passwords_hit) == H


def test_run_profile_prepares_wordlists_only_for_bruteforce(monkeypatch):
    in_namespace(monkeypatch, "aips-att")
    made = []
    monkeypatch.setattr(wordlists, "ensure", lambda *a, **k: made.append(1))
    monkeypatch.setattr(run, "run_command", lambda argv, duration: RunResult(0, 0.1, False))
    run.run_profile("synflood", "hping_2000")
    assert made == []
    run.run_profile("bruteforce", "ssh_t4")
    assert made == [1]


# ---- runner ----------------------------------------------------------------

def test_run_command_caps_long_commands():
    result = run_command(["sleep", "30"], 0.5)
    assert result.capped and result.elapsed < 4


def test_run_command_normal_exit():
    result = run_command(["true"], 5)
    assert result.returncode == 0 and not result.capped


def test_run_command_keeps_the_error_text_of_a_failing_tool():
    result = run_command(["sh", "-c", "echo bad option >&2; exit 3"], 5)
    assert result.returncode == 3 and "bad option" in result.stderr_tail


def test_run_command_missing_tool():
    with pytest.raises(ToolMissingError, match="no-such-tool-xyz"):
        run_command(["no-such-tool-xyz"], 1)


def test_run_command_kills_the_whole_process_group():
    result = run_command(["sh", "-c", "sleep 29.37 & sleep 29.37; wait"], 0.5)   # odd number: no other sleep matches
    assert result.capped
    assert subprocess.run(["pgrep", "-fx", "sleep 29.37"], capture_output=True).returncode == 1


def test_run_profile_checks_the_guard_before_anything_else(monkeypatch):
    in_namespace(monkeypatch, None)
    monkeypatch.setattr(run, "run_command", lambda *a: pytest.fail("a tool was started outside the lab"))
    with pytest.raises(LabGuardError):
        run.run_profile("portscan", "syn_default")


def test_halfopen_rule_is_installed_and_always_removed(monkeypatch):
    in_namespace(monkeypatch, "aips-att")
    steps = []
    monkeypatch.setattr(run, "_nft", lambda script, check=True: steps.append(("nft", script.strip().split("\n")[-1][:40])))

    def interrupted(argv, duration):
        steps.append(("tool", argv[0]))
        raise KeyboardInterrupt

    monkeypatch.setattr(run, "run_command", interrupted)
    with pytest.raises(KeyboardInterrupt):
        run.run_profile("synflood", "hping_halfopen")
    assert [kind for kind, _ in steps] == ["nft", "tool", "nft"]
    assert "delete table ip aips_att_rst" in steps[-1][1]


def test_other_profiles_do_not_touch_the_firewall(monkeypatch):
    in_namespace(monkeypatch, "aips-att")
    monkeypatch.setattr(run, "_nft", lambda *a, **k: pytest.fail("firewall touched"))
    monkeypatch.setattr(run, "run_command", lambda argv, duration: RunResult(0, 0.1, False))
    assert run.run_profile("synflood", "hping_2000").returncode == 0


def test_cli_exits_2_outside_lab():
    result = subprocess.run([sys.executable, "-m", "attacks.run", "portscan", "syn_default"],
                            cwd=ROOT, capture_output=True, text=True)
    assert result.returncode == 2 and "lab" in result.stderr.lower()


def test_cli_prints_one_json_line(monkeypatch, capsys):
    in_namespace(monkeypatch, "aips-att")
    monkeypatch.setattr(run, "run_command", lambda argv, duration: RunResult(0, 1.5, False))
    assert run.main(["synflood", "hping_2000", "--duration", "5"]) == 0
    line = json.loads(capsys.readouterr().out)
    assert line == {"label": "synflood", "profile": "hping_2000", "returncode": 0,
                    "elapsed": 1.5, "capped": False}


def test_cli_a_capped_run_counts_as_success(monkeypatch, capsys):
    in_namespace(monkeypatch, "aips-att")
    monkeypatch.setattr(run, "run_command", lambda argv, duration: RunResult(-15, 5.0, True))
    assert run.main(["portscan", "syn_default"]) == 0


def test_cli_a_failing_tool_is_an_error(monkeypatch, capsys):
    in_namespace(monkeypatch, "aips-att")
    monkeypatch.setattr(run, "run_command", lambda argv, duration: RunResult(1, 0.1, False, "bad option"))
    assert run.main(["portscan", "syn_default"]) == 1
    assert "bad option" in capsys.readouterr().err


def test_tools_run_in_a_scratch_folder_and_leave_no_files_behind(tmp_path, monkeypatch):
    """hydra writes hydra.restore into its working directory when it is stopped at the time limit."""
    monkeypatch.chdir(tmp_path)
    result = run.run_command(["sh", "-c", "echo x > hydra.restore"], 10)
    assert result.returncode == 0
    assert list(tmp_path.iterdir()) == []


def test_wordlists_live_in_the_repository_whatever_the_working_directory(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    assert wordlists.DEFAULT_DIR.is_absolute()
    assert wordlists.DEFAULT_DIR.parts[-2:] == ("data", "wordlists")
