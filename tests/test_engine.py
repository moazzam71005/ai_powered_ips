"""Fast tests for the decision logic. No root or network needed."""
import json
import socket
import struct

import pytest

from ips.detector import ModelDetector, RuleDetector, Verdict
from ips.engine import Config, Engine
from ips.events import CommandReader
from ips.firewall import _clean
from ips.packet import ACK, SYN, TCP, UDP, Packet, parse

ATTACKER, USER, SERVER = "10.0.1.10", "10.0.1.20", "10.0.2.10"


class FakeFirewall:
    def __init__(self):
        self.rules = set()

    def block(self, ip, seconds):
        self.rules.add(ip)

    def unblock(self, ip):
        self.rules.discard(ip)

    def dropped(self):
        return 0


class FakeEvents(list):
    def write(self, time, type, **fields):
        self.append({"time": time, "type": type, **fields})

    def types(self):
        return [e["type"] for e in self]


class FakeDetector:
    def __init__(self):
        self.verdicts = {}

    def observe(self, packet):
        pass

    def score(self, sources, now):
        return {s: self.verdicts.get(s, Verdict("normal", 1.0, [])) for s in sources}


def packet(src=ATTACKER, time=0.0, dst=SERVER, dport=80, flags=SYN):
    return Packet(time, src, dst, TCP, 40000, dport, flags, 60)


@pytest.fixture
def engine():
    return Engine(FakeDetector(), FakeFirewall(), FakeEvents(), Config())


def attack(engine, src=ATTACKER, confidence=0.95):
    engine.detector.verdicts[src] = Verdict("portscan", confidence, ["unique_ports"])


def step(engine, now, src=ATTACKER):
    engine.handle(packet(src, now))
    engine.check(now)


def test_blocks_only_after_two_strikes(engine):
    attack(engine)
    step(engine, 1.0)
    assert engine.events.types() == ["alert"] and not engine.firewall.rules
    step(engine, 1.25)
    assert engine.events.types() == ["alert", "block"]
    assert engine.firewall.rules == {ATTACKER}


def test_strikes_must_be_in_a_row(engine):
    for i in range(6):
        if i % 2:
            engine.detector.verdicts.clear()
        else:
            attack(engine)
        step(engine, 1 + i * 0.25)
    assert not engine.firewall.rules


def test_low_confidence_is_ignored(engine):
    attack(engine, confidence=0.6)
    step(engine, 1.0)
    step(engine, 1.25)
    assert engine.events.types() == []


@pytest.mark.parametrize("ip", [SERVER, "10.0.1.99"])
def test_protected_and_whitelisted_are_never_blocked(ip):
    engine = Engine(FakeDetector(), FakeFirewall(), FakeEvents(), Config(whitelist=["10.0.1.99"]))
    attack(engine, ip)
    step(engine, 1.0, ip)
    step(engine, 1.25, ip)
    engine.command({"cmd": "block", "src": ip}, 2.0)
    assert not engine.firewall.rules
    assert engine.events.types() == ["error"]


def test_block_expires(engine):
    attack(engine)
    step(engine, 1.0)
    step(engine, 1.25)
    engine.check(61.0)
    assert engine.firewall.rules
    engine.check(61.3)
    assert not engine.firewall.rules
    assert engine.events[-1]["reason"] == "expired"


def test_detect_mode_alerts_without_blocking(engine):
    attack(engine)
    step(engine, 1.0)
    step(engine, 1.25)
    engine.command({"cmd": "mode", "mode": "detect"}, 2.0)
    assert not engine.firewall.rules
    step(engine, 8.0)
    step(engine, 8.25)
    assert not engine.firewall.rules
    assert engine.events.types() == ["alert", "block", "unblock", "mode", "alert"]


def test_manual_unblock(engine):
    engine.command({"cmd": "block", "src": ATTACKER}, 1.0)
    assert engine.firewall.rules == {ATTACKER}
    engine.command({"cmd": "unblock", "src": ATTACKER}, 2.0)
    assert not engine.firewall.rules


@pytest.mark.parametrize("command", [
    {}, {"cmd": "x"}, {"cmd": "block"}, {"cmd": "mode", "mode": "off"},
    {"cmd": "block", "src": "10.0.1.1 }; flush ruleset"}])
def test_bad_commands_are_reported_not_fatal(engine, command):
    engine.command(command, 1.0)
    assert engine.events.types() == ["error"] and not engine.firewall.rules


def test_firewall_rejects_anything_but_an_address():
    with pytest.raises(ValueError):
        _clean("10.0.1.1 }; flush ruleset")


def test_stats(engine):
    step(engine, 1.0)
    engine.stats(1.0)
    step(engine, 2.0)
    engine.stats(3.0)
    assert engine.events[-1]["pps"] == 0.5
    json.dumps(engine.events)


def test_spoofed_sources_do_not_pile_up(engine):
    for i in range(3000):
        engine.handle(packet(f"172.16.{i // 250}.{i % 250}", 1.0))
    engine.check(3.0)
    assert not engine.last_seen and not engine.recent and not engine.strikes


# --- parsing ---------------------------------------------------------------

def ip_bytes(proto, payload, fragment=0):
    return struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(payload), 0, fragment, 64, proto, 0,
                       socket.inet_aton(ATTACKER), socket.inet_aton(SERVER)) + payload


def test_parse_tcp_and_udp():
    tcp = struct.pack("!HHIIBBHHH", 1234, 80, 0, 0, 0x50, SYN | ACK, 0, 0, 0)
    assert parse(ip_bytes(TCP, tcp), 5.0) == Packet(5.0, ATTACKER, SERVER, TCP, 1234, 80, SYN | ACK, 40)
    udp = struct.pack("!HHHH", 53, 5353, 8, 0)
    assert parse(ip_bytes(UDP, udp), 5.0)[4:7] == (53, 5353, 0)


def test_parse_survives_odd_packets():
    assert parse(b"", 0) is None
    assert parse(b"\x60" + bytes(39), 0) is None
    assert parse(b"\x4f" + bytes(19), 0) is None
    assert parse(ip_bytes(TCP, b"\x01"), 0).dport == 0
    assert parse(ip_bytes(TCP, bytes([1] * 20), fragment=100), 0).dport == 0


# --- detectors -------------------------------------------------------------

def rule_label(packets):
    rules = RuleDetector()
    for p in packets:
        rules.observe(p)
    return rules.score([ATTACKER], 1.0)[ATTACKER].label


def test_rules():
    assert rule_label([packet(dport=i, time=0.5) for i in range(100)]) == "portscan"
    assert rule_label([packet(time=0.5)] * 500) == "synflood"
    assert rule_label([packet(time=0.5)] * 20 + [packet(time=0.5, flags=ACK)] * 900) == "normal"
    assert rule_label([packet(dport=i, time=-5) for i in range(100)]) == "normal"


def test_model_detector_with_a_real_forest():
    from sklearn.ensemble import RandomForestClassifier
    rows = [[i % 3, 10] for i in range(50)] + [[100 + i, 10] for i in range(50)]
    forest = RandomForestClassifier(20, random_state=0).fit(rows, ["normal"] * 50 + ["portscan"] * 50)

    class Extractor:
        def update(self, packet):
            pass

        def compute(self, src):
            return {"size": 10, "unique_ports": 120 if src == ATTACKER else 1}

    for extra in ({}, {"baseline": {"unique_ports": 1, "size": 10}}):
        detector = ModelDetector(Extractor(), {"model": forest, "features": ["unique_ports", "size"], **extra})
        verdicts = detector.score([ATTACKER, USER], 1.0)
        assert verdicts[ATTACKER].label == "portscan"
        assert verdicts[ATTACKER].reasons == ["unique_ports"]
        assert verdicts[USER].label == "normal"
        assert detector.score([], 1.0) == {}


# --- command file ----------------------------------------------------------

def test_command_reader(tmp_path):
    path = tmp_path / "commands.jsonl"
    path.write_text('{"cmd": "old"}\n')
    reader = CommandReader(str(path))
    assert reader.read() == []
    with open(path, "a") as file:
        file.write('{"cmd": "a"}\nbroken\n{"cmd": ')
    assert reader.read() == [{"cmd": "a"}, {"cmd": "invalid"}]
    with open(path, "a") as file:
        file.write('"b"}\n')
    assert reader.read() == [{"cmd": "b"}]
