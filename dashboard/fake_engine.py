"""Simulated IPS, so the dashboard can be built and shown without the lab.

    python -m dashboard.fake_engine            # writes data/fake/events.jsonl
    python -m dashboard.app --data data/fake   # in a second terminal

It runs the REAL decision logic (ips.engine.Engine and ips.main.Runner): only
the packets, the detector and the firewall are made up. So strikes, blocking,
expiry and the dashboard's commands behave exactly as they will live.
Every event it writes carries "fake": true and the dashboard says so on screen.
Runs on Windows too; no root needed.
"""
import argparse
import os
import random
import time
from typing import NamedTuple

from ips.detector import NORMAL, Verdict
from ips.engine import Config, Engine
from ips.events import CommandReader, EventLog
from ips.main import Runner
from ips.packet import ACK, PSH, RST, SYN, TCP, Packet

SERVER = "10.0.2.10"
USERS = ["10.0.1.20", "10.0.1.21", "10.0.1.22", "10.0.1.23"]
TICK = 0.05
RECOGNITION_DELAY = 0.6   # seconds of attack traffic before the "model" starts to notice


class Attack(NamedTuple):
    src: str
    label: str
    start: float     # seconds into the cycle
    end: float
    pps: int
    reasons: list


# One cycle of the scenario, repeated forever.
CYCLE = 90.0
ATTACKS = [
    Attack("10.0.1.10", "portscan", 12, 32, 300, ["unique_ports", "unanswered_ratio", "rst_ratio"]),
    Attack("10.0.1.66", "synflood", 40, 65, 2500, ["syn_ratio", "new_conn_rate", "unanswered_ratio"]),
]
HEAVY_DOWNLOAD = (70, 85, "10.0.1.21")   # busy but legitimate: must NOT be blocked


class FakeEvents(EventLog):
    def write(self, time, type, **fields):
        super().write(time, type, fake=True, **fields)


class FakeFirewall:
    def __init__(self, clock=time.time):
        self.clock = clock
        self.until = {}
        self.drops = 0

    def block(self, ip, seconds):
        self.until[ip] = self.clock() + seconds

    def unblock(self, ip):
        self.until.pop(ip, None)

    def is_blocked(self, ip, now):
        return self.until.get(ip, 0) > now

    def dropped(self):
        return self.drops


class ScriptDetector:
    """Pretends to be the model: it knows which sources the scenario made attackers."""

    def __init__(self, attackers):
        self.attackers = attackers          # src -> Attack, filled while an attack runs
        self.first_seen = {}
        self.last_seen = {}
        self.checks = {}

    def observe(self, packet):
        src = packet.src
        if src in self.attackers:
            if packet.time - self.last_seen.get(src, 0) > 1.0:   # a new burst
                self.first_seen[src] = packet.time
                self.checks[src] = 0
            self.last_seen[src] = packet.time

    def score(self, sources, now):
        verdicts = {}
        for src in sources:
            attack = self.attackers.get(src)
            if not attack or now - self.first_seen.get(src, now) < RECOGNITION_DELAY:
                verdicts[src] = Verdict(NORMAL, round(random.uniform(0.86, 0.99), 3), [])
                continue
            self.checks[src] += 1
            # Confidence grows as more of the attack is seen: 0.72, 0.84, 0.93 ...
            confidence = min(0.98, 0.6 + 0.12 * self.checks[src]) - random.uniform(0, 0.03)
            verdicts[src] = Verdict(attack.label, confidence, attack.reasons)
        return verdicts


class Traffic:
    def __init__(self, engine, firewall, detector):
        self.engine, self.firewall, self.detector = engine, firewall, detector
        self.port = {}
        self.carry = {}   # fractional packets left over from the last tick

    def count(self, key, pps):
        expected = pps * TICK * random.uniform(0.8, 1.2) + self.carry.get(key, 0)
        whole = int(expected)
        self.carry[key] = expected - whole
        return whole

    def send(self, packet, reply=None):
        if self.firewall.is_blocked(packet.src, packet.time):
            self.firewall.drops += 1   # the kernel drops it, Python never sees it
            return
        self.engine.handle(packet)
        if reply:
            self.engine.handle(reply)

    def tick(self, now, t):
        for user in USERS:
            heavy = HEAVY_DOWNLOAD[0] <= t < HEAVY_DOWNLOAD[1] and user == HEAVY_DOWNLOAD[2]
            for _ in range(self.count(user, 40 if not heavy else 250)):
                port = random.randint(40000, 60000)
                self.send(Packet(now, user, SERVER, TCP, port, 80, ACK | PSH, random.randint(60, 600)),
                          Packet(now, SERVER, user, TCP, 80, port, ACK, 1500 if heavy else 900))
            if heavy:   # big download: the server sends far more than the user
                for _ in range(self.count(user + "dl", 900)):
                    self.engine.handle(Packet(now, SERVER, user, TCP, 80, 50000, ACK, 1500))

        self.detector.attackers.clear()
        for attack in ATTACKS:
            if not attack.start <= t < attack.end:
                continue
            self.detector.attackers[attack.src] = attack
            for _ in range(self.count(attack.src, attack.pps)):
                sport = random.randint(1024, 65535)
                if attack.label == "portscan":
                    dport = self.port[attack.src] = self.port.get(attack.src, 0) % 65535 + 1
                    self.send(Packet(now, attack.src, SERVER, TCP, sport, dport, SYN, 44),
                              Packet(now, SERVER, attack.src, TCP, dport, sport, RST | ACK, 40))
                else:
                    self.send(Packet(now, attack.src, SERVER, TCP, sport, 80, SYN, 60))


def main():
    parser = argparse.ArgumentParser(description="Simulated IPS events for the dashboard")
    parser.add_argument("--data", default=os.path.join("data", "fake"))
    parser.add_argument("--mode", choices=["block", "detect"], default="block")
    parser.add_argument("--block-seconds", type=int, default=30)
    args = parser.parse_args()

    os.makedirs(args.data, exist_ok=True)
    events_path = os.path.join(args.data, "events.jsonl")
    open(events_path, "w").close()   # start each run with an empty log
    events = FakeEvents(events_path)
    firewall = FakeFirewall()
    detector = ScriptDetector({})
    engine = Engine(detector, firewall, events,
                    Config(mode=args.mode, block_seconds=args.block_seconds))
    runner = Runner(engine, CommandReader(os.path.join(args.data, "commands.jsonl")))
    traffic = Traffic(engine, firewall, detector)

    print(f"Writing simulated events to {events_path} (Ctrl+C to stop)")
    print(f"Scenario every {CYCLE:.0f} s: port scan at 12 s, SYN flood at 40 s, heavy download at 70 s")
    start = time.time()
    events.write(start, "mode", mode=engine.mode, started=True)
    try:
        while True:
            now = time.time()
            traffic.tick(now, (now - start) % CYCLE)
            runner.periodic(now)
            time.sleep(max(0.0, TICK - (time.time() - now)))
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
