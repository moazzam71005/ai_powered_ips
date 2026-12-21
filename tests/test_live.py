"""Real packets through the real IPS, in throwaway network namespaces.

Needs root. Every test gets its own network, so they can run side by side.
"""
import json
import os
import subprocess
import sys
import time
import uuid

import pytest

pytestmark = pytest.mark.skipif(not hasattr(os, "geteuid") or os.geteuid() != 0, reason="needs root")

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ATTACKER, USER, SERVER = "10.0.1.10", "10.0.1.20", "10.0.2.10"
HOSTS = ("att", "usr", "ips", "srv")


def sh(command, check=True):
    return subprocess.run(command, shell=True, check=check, capture_output=True, text=True, timeout=40)


class Net:
    def __init__(self, folder):
        self.id = "t" + uuid.uuid4().hex[:6]
        self.data = str(folder)
        self.processes = []
        self.ips = None

    def name(self, host):
        return f"{self.id}-{host}"

    def build(self):
        for host in HOSTS:
            sh(f"ip netns add {self.name(host)} && ip -n {self.name(host)} link set lo up")
        ips = self.name("ips")
        sh(f"ip -n {ips} link add br0 type bridge && ip -n {ips} addr add 10.0.1.1/24 dev br0 "
           f"&& ip -n {ips} link set br0 up")
        for host, ip, gateway in (("att", ATTACKER, "10.0.1.1"), ("usr", USER, "10.0.1.1"),
                                  ("srv", SERVER, "10.0.2.1")):
            ns = self.name(host)
            sh(f"ip link add eth0 netns {ns} type veth peer name {host} netns {ips} "
               f"&& ip -n {ns} addr add {ip}/24 dev eth0 && ip -n {ns} link set eth0 up "
               f"&& ip -n {ips} link set {host} up && ip -n {ns} route add default via {gateway}")
            sh(f"ip -n {ips} link set {host} master br0" if host != "srv"
               else f"ip -n {ips} addr add 10.0.2.1/24 dev srv")
        sh(f"ip netns exec {ips} sysctl -w net.ipv4.ip_forward=1")
        self.start("srv", f"{sys.executable} -m http.server 80 --directory {self.data}")
        self.wait(lambda: self.web("usr"))

    def start(self, host, command, **options):
        process = subprocess.Popen(["ip", "netns", "exec", self.name(host), *command.split()],
                                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, **options)
        self.processes.append(process)
        return process

    def start_ips(self, *options):
        self.ips = self.start("ips", " ".join(
            [sys.executable, "-m ips.main --detector rules --data", self.data, *options]), cwd=ROOT)
        self.wait(lambda: self.events("stats"))

    def run(self, host, command):
        return sh(f"ip netns exec {self.name(host)} {command}", check=False)

    def ping(self, host):
        return self.run(host, f"ping -c1 -W1 {SERVER}").returncode == 0

    def web(self, host):
        return self.run(host, f"curl -s -m2 -o /dev/null http://{SERVER}/").returncode == 0

    def events(self, type):
        try:
            with open(f"{self.data}/events.jsonl") as file:
                lines = file.read().split("\n")[:-1]   # skip a half-written last line
        except FileNotFoundError:
            return []
        return [e for e in map(json.loads, lines) if e["type"] == type]

    def send(self, **command):
        with open(f"{self.data}/commands.jsonl", "a") as file:
            file.write(json.dumps(command) + "\n")

    def wait(self, condition, seconds=8):
        end = time.time() + seconds
        while time.time() < end:
            if condition():
                return
            time.sleep(0.1)
        pytest.fail("timed out waiting")

    def close(self):
        for process in self.processes:
            process.terminate()
        for process in self.processes:
            process.wait(5)
        for host in HOSTS:
            sh(f"ip netns del {self.name(host)}", check=False)


@pytest.fixture
def net(tmp_path):
    network = Net(tmp_path)
    try:
        network.build()
        yield network
    finally:
        network.close()


def test_manual_block(net):
    net.start_ips()
    assert net.ping("att") and net.ping("usr")
    net.send(cmd="block", src=ATTACKER)
    net.wait(lambda: net.events("block"))
    assert not net.ping("att") and net.ping("usr")
    net.send(cmd="unblock", src=ATTACKER)
    net.wait(lambda: net.events("unblock"))
    assert net.ping("att")


def test_scan_is_blocked_and_expires(net):
    net.start_ips("--block-seconds 4")
    scan = net.start("att", f"nmap -n -Pn -sS --max-rate 400 -p1-4000 {SERVER}")
    net.wait(lambda: net.events("block"))
    assert net.events("block")[0]["label"] == "portscan"
    assert not net.ping("att") and net.web("usr")
    scan.terminate()
    net.wait(lambda: net.events("unblock"))
    assert net.ping("att")
    assert {e["src"] for e in net.events("block")} == {ATTACKER}
    assert not net.events("error")


def test_detect_mode_lets_scan_finish(net):
    net.start_ips("--mode detect")
    result = net.run("att", f"nmap -n -Pn -sS --max-rate 400 -p1-1000 {SERVER}")
    assert "80/tcp" in result.stdout and "open" in result.stdout
    assert net.events("alert") and not net.events("block")
    assert net.ping("att")


def test_syn_flood_is_blocked(net):
    net.start_ips()
    # nping sends far faster than --rate here, so the count must outlast the block.
    net.start("att", f"nping --tcp --flags syn -p80 --rate 2000 -c 1000000 -H -N {SERVER}")
    net.wait(lambda: net.events("block"))
    assert net.events("block")[0]["label"] == "synflood"
    assert all(net.web("usr") for _ in range(5))
    net.wait(lambda: net.events("stats")[-1]["dropped_total"] > 1000)
    assert {e["src"] for e in net.events("block")} == {ATTACKER}


@pytest.mark.parametrize("crash", [False, True])
def test_traffic_flows_when_ips_stops(net, crash):
    net.start_ips()
    net.ips.kill() if crash else net.ips.terminate()
    net.ips.wait(5)
    assert net.web("usr")
    tables = net.run("ips", "nft list tables").stdout
    assert ("aips" in tables) == crash
