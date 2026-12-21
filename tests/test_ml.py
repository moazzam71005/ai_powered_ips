"""Recordings -> dataset -> model -> engine, on small made-up recordings.

These check that the steps work together. They say nothing about how accurate
the real model is.
"""
import random
import socket
import struct

import joblib
import numpy as np
import pytest

from ips.detector import ModelDetector
from ips.engine import Config, Engine
from ips.features import FEATURES
from ips.packet import ACK, RST, SYN, TCP, Packet
from ml.dataset import build, read_pcap
from ml.evaluate import decide, false_positive_rate, metrics_table, write_report
from ml.train import split_sessions, train
from tests.test_engine import ATTACKER, SERVER, USER, FakeEvents, FakeFirewall


def write_pcap(path, packets, link=1):
    with open(path, "wb") as file:
        file.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 128, link))
        for p in packets:
            data = (b"\0" * 12 + b"\x08\x00" if link == 1 else b"") + struct.pack(
                "!BBHHHBBH4s4s", 0x45, 0, p.size, 0, 0, 64, p.proto, 0,
                socket.inet_aton(p.src), socket.inet_aton(p.dst)) + struct.pack(
                "!HHIIBBHHH", p.sport, p.dport, 0, 0, 0x50, p.flags, 0, 0, 0)
            file.write(struct.pack("<IIII", int(p.time), round(p.time % 1 * 1e6), len(data), p.size + 14))
            file.write(data)


def browsing(rng, start=100.0, seconds=8, src=USER):
    packets, time = [], start
    while time < start + seconds:
        port = rng.randrange(30000, 60000)
        steps = [(True, SYN, 60), (False, SYN | ACK, 60), (True, ACK, 52), (True, ACK, 300)]
        steps += [(False, ACK, 1500), (True, ACK, 52)] * rng.randrange(1, 60)
        for outgoing, flags, size in steps:
            time += rng.uniform(0.0002, 0.003)
            packets.append(Packet(time, src, SERVER, TCP, port, 80, flags, size) if outgoing
                           else Packet(time, SERVER, src, TCP, 80, port, flags, size))
        time += rng.uniform(0.01, 0.8)
    return packets


def scan(rng, start=100.0, seconds=6):
    packets, time, rate = [], start, rng.uniform(100, 600)
    for port in range(1, int(seconds * rate)):
        time += rng.expovariate(rate)
        packets.append(Packet(time, ATTACKER, SERVER, TCP, 50000, port, SYN, 44))
        packets.append(Packet(time, SERVER, ATTACKER, TCP, port, 50000, RST | ACK, 40))
    return packets


def flood(rng, start=100.0, seconds=4):
    rate = rng.uniform(800, 2000)
    return [Packet(start + i / rate, ATTACKER, SERVER, TCP, 1024 + i, 80, SYN, 40)
            for i in range(int(seconds * rate))]


@pytest.fixture(scope="module")
def table(tmp_path_factory):
    folder = tmp_path_factory.mktemp("raw")
    for i in range(4):
        rng = random.Random(i)
        write_pcap(folder / f"normal_{i}.pcap", browsing(rng))
        for name, attack in (("portscan", scan), ("synflood", flood)):
            write_pcap(folder / f"{name}_{i}.pcap",
                       sorted(attack(rng) + browsing(rng, seconds=4)))
    return build(folder)


@pytest.mark.parametrize("link", [1, 101])
def test_pcap_round_trip(tmp_path, link):
    packets = [Packet(5.25, ATTACKER, SERVER, TCP, 1, 80, SYN, 60),
               Packet(6.5, SERVER, ATTACKER, TCP, 80, 1, ACK, 1500)]
    write_pcap(tmp_path / "a.pcap", packets, link)
    assert list(read_pcap(tmp_path / "a.pcap")) == packets
    with open(tmp_path / "a.pcap", "r+b") as file:   # cut off mid-packet
        file.truncate((tmp_path / "a.pcap").stat().st_size - 5)
    assert list(read_pcap(tmp_path / "a.pcap")) == packets[:1]


def test_oversized_packets_are_split_like_the_live_ones(tmp_path):
    write_pcap(tmp_path / "a.pcap", [Packet(1.0, SERVER, USER, TCP, 80, 9, ACK, 40 + 1460 * 2 + 100)])
    assert [p.size for p in read_pcap(tmp_path / "a.pcap")] == [1500, 1500, 140]


def test_unusable_recordings_are_refused(tmp_path):
    path = tmp_path / "portscan_01.pcap"
    write_pcap(path, [], link=113)
    with pytest.raises(ValueError, match="-i any"):
        list(read_pcap(path))
    path.write_bytes(b"\x0a\x0d\x0d\x0a" + bytes(40))
    with pytest.raises(ValueError, match="pcapng"):
        list(read_pcap(path))
    path.rename(tmp_path / "scan_01.pcap")
    with pytest.raises(ValueError, match="<label>_<session>"):
        build(tmp_path)


def test_dataset_labels(table):
    assert set(table["label"]) == {"normal", "portscan", "synflood"}
    assert set(table["src"]) == {ATTACKER, USER}   # the server is never scored
    assert (table.loc[table["src"] == USER, "label"] == "normal").all()
    assert (table.loc[table["src"] == ATTACKER, "label"] != "normal").all()
    assert not table[FEATURES].isna().any().any()


def test_no_session_is_in_both_halves(table):
    kept, held_out = split_sessions(table)
    assert not set(kept) & set(held_out)
    assert {s.split("_")[0] for s in held_out} == {"normal", "portscan", "synflood"}
    with pytest.raises(ValueError, match="at least 2"):
        split_sessions(table[table["session"].isin(["normal_0", "normal_1", "portscan_0"])])


def test_trained_model_blocks_the_attacker_only(table, tmp_path):
    bundle, unseen, _ = train(table)
    joblib.dump(bundle, tmp_path / "model.joblib")
    for attack, label in ((scan, "portscan"), (flood, "synflood")):
        rng = random.Random(99)
        detector = ModelDetector.load(tmp_path / "model.joblib")
        engine = Engine(detector, FakeFirewall(), FakeEvents(), Config())
        next_check = 0
        for packet in sorted(attack(rng) + browsing(rng)):
            engine.handle(packet)
            if packet.time >= next_check:
                next_check = packet.time + 0.25
                engine.check(packet.time)
        blocks = [e for e in engine.events if e["type"] == "block"]
        assert [(b["src"], b["label"]) for b in blocks] == [(ATTACKER, label)]
        assert blocks[0]["reasons"] and set(blocks[0]["reasons"]) <= set(FEATURES)


def test_report(table, tmp_path):
    bundle, unseen, _ = train(table)
    predicted = decide(bundle["model"], unseen[FEATURES].to_numpy())
    text = write_report(tmp_path, "x", "Title", "Notes", unseen["label"],
                        {"Random Forest": predicted, "Fixed rules": unseen["rule"]}, bundle["model"], FEATURES)
    assert "Fixed rules" in text
    assert {p.name for p in tmp_path.iterdir()} == {"x_metrics.md", "x_confusion.png", "x_features.png"}


def test_metrics_by_hand():
    truth = np.array(["normal"] * 4 + ["portscan"] * 4)
    predicted = np.array(["normal"] * 3 + ["portscan"] * 4 + ["normal"])
    assert false_positive_rate(truth, predicted) == 0.25
    assert "| m | 75.00% | 25.00% | 25.00% |" in metrics_table(truth, {"m": predicted})
