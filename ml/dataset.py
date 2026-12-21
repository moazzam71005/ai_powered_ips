"""Turns the recordings into one labelled table:

    python -m ml.dataset          # data/raw/*.pcap -> data/dataset.csv

Each recording is replayed through the real engine, so there is one row for
every time the live IPS would have scored a source.
"""
import argparse
import struct
import sys
from pathlib import Path

import pandas as pd

from ips.detector import NORMAL, RuleDetector
from ips.engine import Config, Engine
from ips.features import FEATURES, FeatureExtractor
from ips.main import CHECK_EVERY
from ips.packet import parse

LABELS = [NORMAL, "portscan", "synflood", "bruteforce", "httpflood"]
MTU = 1500
ETHERNET, RAW_IP = 1, (12, 101, 228)


def read_pcap(path):
    """Yields the IPv4 packets of a tcpdump recording."""
    with open(path, "rb") as file:
        header = file.read(24)
        for order in "<>":
            magic = struct.unpack(order + "I", header[:4])[0] if len(header) == 24 else 0
            if magic in (0xA1B2C3D4, 0xA1B23C4D):
                break
        else:
            raise ValueError(f"{path}: not a pcap file. Convert pcapng with: tcpdump -r in -w out.pcap")
        fraction = 1e-6 if magic == 0xA1B2C3D4 else 1e-9
        link = struct.unpack(order + "I", header[20:])[0] & 0xFFFF
        if link != ETHERNET and link not in RAW_IP:
            raise ValueError(f"{path}: record on one interface, not '-i any', which "
                             "captures every packet more than once")
        record = struct.Struct(order + "IIII")
        while len(head := file.read(16)) == 16:
            seconds, part, length, _ = record.unpack(head)
            data = file.read(length)
            if len(data) < length:   # the recording was cut off mid-packet
                return
            if link == ETHERNET:
                if data[12:14] != b"\x08\x00":
                    continue
                data = data[14:]
            packet = parse(data, seconds + part * fraction)
            if packet:
                yield from split(packet)


def split(packet):
    """tcpdump can record one huge packet where the live IPS gets several normal
    ones, because the network card (real or virtual) does the splitting later."""
    if packet.size <= MTU:
        return [packet]
    headers = 40
    payload = packet.size - headers
    step = MTU - headers
    return [packet._replace(size=min(step, payload - start) + headers)
            for start in range(0, payload, step)]


class Recorder:
    """Stands in for the detector: writes down what it is asked to score."""

    def __init__(self):
        self.extractor = FeatureExtractor()
        self.rules = RuleDetector()
        self.rows = []

    def observe(self, packet):
        self.extractor.update(packet)
        self.rules.observe(packet)

    def score(self, sources, now):
        rules = self.rules.score(sources, now)
        self.rows += [{"src": src, "time": now, "rule": rules[src].label,
                       **self.extractor.compute(src)} for src in sources]
        return {}   # no verdicts, so the engine never alerts or blocks


def replay(packets, config):
    recorder = Recorder()
    engine = Engine(recorder, firewall=None, events=None, config=config)
    next_check = 0.0
    for packet in packets:
        engine.handle(packet)
        if packet.time >= next_check:
            next_check = packet.time + CHECK_EVERY
            engine.check(packet.time)
    return recorder.rows


def build(folder, normal_ips=("10.0.1.20",), protected=("10.0.2.0/24",)):
    paths = sorted(Path(folder).glob("*.pcap"))
    if not paths:
        raise ValueError(f"no .pcap files in {folder}")
    rows = []
    for path in paths:
        label = path.stem.split("_")[0]
        if label not in LABELS or "_" not in path.stem:
            raise ValueError(f"{path.name}: the name must be <label>_<session>.pcap, "
                             f"with a label from {', '.join(LABELS)}")
        found = replay(read_pcap(path), Config(protected=list(protected)))
        if not found:
            raise ValueError(f"{path.name}: no traffic from clients in it")
        for row in found:
            row["session"] = path.stem
            # The normal user may be browsing while the attack is recorded.
            row["label"] = NORMAL if row["src"] in normal_ips else label
        print(f"{path.name}: {len(found)} rows", file=sys.stderr)
        rows += found
    return pd.DataFrame(rows)[["session", "src", "time", "label", "rule", *FEATURES]]


def main():
    parser = argparse.ArgumentParser(description="Build the training table from recordings")
    parser.add_argument("--raw", default="data/raw")
    parser.add_argument("--out", default="data/dataset.csv")
    parser.add_argument("--normal-ips", nargs="*", default=["10.0.1.20"],
                        help="sources that are normal even in an attack recording")
    parser.add_argument("--protect", nargs="*", default=["10.0.2.0/24"],
                        help="our own servers, which are never scored")
    args = parser.parse_args()
    try:
        table = build(args.raw, args.normal_ips, args.protect)
    except ValueError as error:
        sys.exit(str(error))
    table.to_csv(args.out, index=False)
    print(table.groupby("label").agg(sessions=("session", "nunique"), rows=("src", "size")))


if __name__ == "__main__":
    main()
