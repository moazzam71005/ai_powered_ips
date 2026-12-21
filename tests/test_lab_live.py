"""The real lab: network namespaces, services, attacks and the recorder.

Needs root and the tools from lab/setup.sh. Without root every test is skipped.

    sudo /opt/aips-venv/bin/python -m pytest tests/test_lab_live.py -q

The tests share one lab. If it was already up it is left up afterwards.
"""
import json
import os
import signal
import subprocess
import sys
import time

import pytest

from attacks import profiles, sessions, validate

pytestmark = pytest.mark.skipif(not hasattr(os, "geteuid") or os.geteuid() != 0, reason="needs root")

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LAB = "bash lab/lab.sh"
SERVER = "10.0.2.10"


def sh(command, timeout=120):
    return subprocess.run(command, shell=True, cwd=ROOT, capture_output=True, text=True, timeout=timeout)


def on(host, *argv, timeout=60):
    """Run a command on one lab machine (att, usr, ips, srv)."""
    return subprocess.run(["bash", "lab/lab.sh", "exec", host, *argv], cwd=ROOT,
                          capture_output=True, text=True, timeout=timeout)


@pytest.fixture(scope="module")
def lab():
    was_up = sh(f"{LAB} status").returncode == 0
    result = sh(f"{LAB} up")
    assert result.returncode == 0, result.stdout + result.stderr
    yield
    if not was_up:
        sh(f"{LAB} down")


def test_up_works_on_a_machine_that_has_its_own_eth0():
    """WSL always has an eth0. Creating a veth called eth0 straight into a namespace used to fail with
    'File exists' because the name was checked on the host. Runs in a throwaway network of its own."""
    script = ("mount -t tmpfs tmpfs /run && ip link set lo up && ip link add eth0 type dummy "
              f"&& ip link set eth0 up && {LAB} up && {LAB} status && {LAB} down")
    result = sh(f"unshare --net --mount --propagation private bash -c '{script}'", timeout=120)
    assert result.returncode == 0, result.stdout + result.stderr


def test_up_twice(lab):
    assert sh(f"{LAB} up").returncode == 0
    # The second "up" must not start a second copy of the web server.
    assert sh("pgrep -fc '[l]ab.services.web'").stdout.strip() == "1"


def test_topology(lab):
    for host in ("att", "usr"):
        assert sh(f"{LAB} exec {host} ping -c1 -W1 {SERVER}").returncode == 0
    addresses = sh(f"{LAB} exec ips ip -br addr").stdout
    assert "10.0.1.1" in addresses and "10.0.2.1" in addresses
    assert sh(f"{LAB} exec ips sysctl -n net.ipv4.ip_forward").stdout.strip() == "1"


def test_status_exit_codes(lab):
    assert sh(f"{LAB} status").returncode == 0


def test_recovers_from_partial_lab(lab):
    sh("ip netns del aips-usr")
    assert sh(f"{LAB} status").returncode == 1
    assert sh(f"{LAB} down").returncode == 0
    assert sh(f"{LAB} up").returncode == 0
    assert sh(f"{LAB} status").returncode == 0


def test_web_reachable_from_user(lab):
    result = on("usr", "curl", "-s", "-o", "/dev/null", "-w", "%{http_code}", f"http://{SERVER}/")
    assert result.stdout == "200"


def test_udp_reachable_from_attacker(lab):
    code = ("import socket; s = socket.socket(2, 2); s.settimeout(3); "
            f"s.sendto(b'\\x01\\x02hi', ('{SERVER}', 53)); print(len(s.recvfrom(512)[0]))")
    assert on("att", "python3", "-c", code).stdout.strip() == "100"


def test_ssh_banner_from_attacker(lab):
    code = f"import socket; print(socket.create_connection(('{SERVER}', 22), 3).recv(100).decode().strip())"
    assert on("att", "python3", "-c", code).stdout.startswith("SSH-2.0-OpenSSH")


def test_status_reports_servers(lab):
    output = sh(f"{LAB} status").stdout
    for name in ("web", "udp", "ssh"):
        assert f"{name} server: running" in output


ATTACK_PROFILES = [(label, name) for label in ("portscan", "synflood", "bruteforce", "httpflood")
                   for name in profiles.names(label)]


@pytest.mark.parametrize("label,name", ATTACK_PROFILES)
def test_each_profile_runs_in_lab(lab, label, name):
    result = on("att", "python3", "-m", "attacks.run", label, name, "--duration", "5", timeout=90)
    assert result.returncode == 0, result.stderr
    assert json.loads(result.stdout.strip().splitlines()[-1])["profile"] == name


def test_halfopen_rule_is_active_while_running_and_removed_after(lab):
    command = ["bash", "lab/lab.sh", "exec", "att", "python3", "-m", "attacks.run",
               "synflood", "hping_halfopen", "--duration", "30"]
    process = subprocess.Popen(command, cwd=ROOT, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        time.sleep(3)
        assert "aips_att_rst" in on("att", "nft", "list", "tables").stdout   # the test can fail
    finally:
        process.terminate()   # SIGTERM: attacks.run must still clean up
        process.wait(20)
    assert "aips_att_rst" not in on("att", "nft", "list", "tables").stdout
    assert sh("pgrep -fc '[h]ping3'").stdout.strip() == "0"


def test_bruteforce_reaches_ssh_target(lab):
    """The decision gate for hydra: it must really get as far as failing logins on the paramiko server."""
    log = "/run/aips-lab/ssh.log"
    before = sh(f"grep -c AUTH_FAIL {log}").stdout.strip() or "0"
    result = on("att", "python3", "-m", "attacks.run", "bruteforce", "ssh_t4", "--duration", "10", timeout=90)
    assert result.returncode == 0, result.stderr
    after = sh(f"grep -c AUTH_FAIL {log}").stdout.strip()
    assert int(after) - int(before) >= 20, f"hydra did not get far: {before} -> {after} failed logins"
    assert not os.path.exists(os.path.join(ROOT, "hydra.restore")), "hydra left its restore file in the repository"


def test_lab_survives_http_flood(lab):
    result = on("att", "python3", "-m", "attacks.run", "httpflood", "ab_c200", "--duration", "10", timeout=90)
    assert result.returncode == 0, result.stderr
    page = on("usr", "curl", "-s", "-o", "/dev/null", "-w", "%{http_code}", "--max-time", "10",
              "http://10.0.2.10/")
    assert page.stdout == "200"


def test_guard_refuses_from_the_real_computer(lab):
    assert sh("python3 -m attacks.run portscan syn_default --duration 3").returncode == 2


def test_guard_refuses_outside_targets_even_in_the_lab(lab):
    result = on("att", "python3", "-m", "attacks.run", "portscan", "syn_default", "--target", "8.8.8.8")
    assert result.returncode == 2 and "refusing" in result.stderr


@pytest.mark.parametrize("activity", ["browse", "fast_clicks", "download", "chatter", "mixed"])
def test_normal_activities_run_in_lab(lab, activity):
    result = on("usr", "python3", "-m", "attacks.normal", activity, "--duration", "5", timeout=60)
    assert result.returncode == 0, result.stderr
    counts = json.loads(result.stdout.strip().splitlines()[-1])
    assert counts["errors"] == 0
    assert counts["bytes"] > 0 or counts["udp"] > 0


@pytest.mark.parametrize("session_id", ["normal_01", "portscan_01", "synflood_01"])
def test_record_a_short_session_of_each_kind(lab, tmp_path, session_id):
    result = sh(f"python3 -m attacks.record --session {session_id} --quick --out {tmp_path}", timeout=300)
    assert result.returncode == 0, result.stdout + result.stderr
    session = sessions.by_id(session_id)
    summary = validate.summarize(tmp_path / f"{session_id}.pcap")
    assert validate.check_session(summary, session) == []
    from ml.dataset import build   # Hassan's code must be able to turn it into training rows
    labels = set(build(tmp_path)["label"])
    assert labels == ({"normal"} if session.label == "normal" else {"normal", session.label})


def test_recording_is_refused_while_the_ips_runs(lab, tmp_path):
    on("ips", "nft", "add", "table", "ip", "aips")   # what the engine installs when it starts
    try:
        result = sh(f"python3 -m attacks.record --session portscan_01 --quick --out {tmp_path}")
    finally:
        on("ips", "nft", "delete", "table", "ip", "aips")
    assert result.returncode == 1 and "IPS" in result.stdout
    assert list(tmp_path.glob("*.pcap")) == []


def test_ctrl_c_leaves_nothing_running_and_no_half_file(lab, tmp_path):
    process = subprocess.Popen(["python3", "-m", "attacks.record", "--session", "portscan_01",
                                "--out", str(tmp_path)], cwd=ROOT, stdout=subprocess.DEVNULL,
                               stderr=subprocess.DEVNULL)
    time.sleep(8)   # past the lead-in: tcpdump, the user's traffic and the scan are all running
    assert sh("pgrep -c -x 'tcpdump|nmap'").stdout.strip() != "0"   # so this test can fail
    process.send_signal(signal.SIGINT)
    process.wait(60)
    assert sh("pgrep -c -x 'tcpdump|nmap|hping3'").stdout.strip() == "0"
    assert sh("pgrep -fc '[a]ttacks[.](normal|run)'").stdout.strip() == "0"
    assert list(tmp_path.glob("*pcap")) == [] and list(tmp_path.glob(".*pcap")) == []


def _events(path, kind):
    try:
        lines = open(path).read().split("\n")[:-1]   # skip a half-written last line
    except FileNotFoundError:
        return []
    return [e for e in map(json.loads, lines) if e["type"] == kind]


QUEUE_PROBE = """
table ip aips_probe {
    chain forward {
        type filter hook forward priority 0; policy accept;
        queue flags bypass to 0
    }
}
"""


def kernel_can_queue_packets():
    """Moazzam's engine needs nftables' `queue` rule. The stock WSL2 kernel is built without it
    (CONFIG_NFT_QUEUE is not set), so the engine cannot run there at all."""
    probe = subprocess.run(["bash", "lab/lab.sh", "exec", "ips", "nft", "-f", "-"], cwd=ROOT,
                           input=QUEUE_PROBE, capture_output=True, text=True)
    on("ips", "nft", "delete", "table", "ip", "aips_probe")
    return probe.returncode == 0


def test_demo_scan_is_blocked_by_rule_ips(lab, tmp_path):
    """The whole project in one test: Ahmad's attack against Moazzam's engine, normal user unharmed."""
    if not kernel_can_queue_packets():
        pytest.skip("this kernel has no nftables queue support (stock WSL2: CONFIG_NFT_QUEUE is not set), "
                    "so the IPS engine cannot run here; use a kernel or VM that has it")
    events = tmp_path / "events.jsonl"
    log = open(tmp_path / "engine.log", "w")
    engine = subprocess.Popen(
        ["bash", "lab/lab.sh", "exec", "ips", sys.executable, "-m", "ips.main", "--detector", "rules",
         "--block-seconds", "5", "--data", str(tmp_path)],
        cwd=ROOT, stdout=log, stderr=subprocess.STDOUT)
    try:
        end = time.time() + 15
        while not _events(events, "stats") and time.time() < end:
            time.sleep(0.2)
        assert _events(events, "stats"), "the IPS engine did not start: " + (tmp_path / "engine.log").read_text()[-800:]
        demo = sh("bash attacks/demo.sh scan", timeout=120)
        assert demo.returncode == 0, demo.stdout + demo.stderr
        blocked = {e["src"] for e in _events(events, "block")}
        assert blocked == {"10.0.1.10"}, f"expected only the attacker blocked, got {blocked}"
        page = on("usr", "curl", "-s", "-o", "/dev/null", "-w", "%{http_code}", "--max-time", "10",
                  "http://10.0.2.10/")
        assert page.stdout == "200"
    finally:
        engine.terminate()
        engine.wait(20)
    assert " aips" not in on("ips", "nft", "list", "tables").stdout   # the engine cleaned up


# Keep this test last: it takes the lab down and brings it back up.
def test_down_removes_everything_and_is_repeatable(lab):
    sh(f"{LAB} down")
    assert "aips-" not in sh("ip netns list").stdout
    assert sh(f"{LAB} down").returncode == 0
    assert sh("ls /run/aips-lab/*.pid 2>/dev/null").stdout == ""   # servers stopped, pid files gone
    assert sh("pgrep -fc '[l]ab.services'").stdout.strip() == "0"
    assert sh(f"{LAB} up").returncode == 0   # leave the lab up for whatever runs next
