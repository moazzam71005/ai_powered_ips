"""Checks a recording before it is kept.

The packets are read with Hassan's own reader (ml.dataset.read_pcap), so a file
that passes here is one his training code can read, and the per-source counts
are what the model will see.
"""
import struct
from collections import Counter
from dataclasses import dataclass
from pathlib import Path

from lab.config import ATTACKER, SERVER, USER

PCAP_MAGICS = (0xA1B2C3D4, 0xA1B23C4D)
PCAPNG_MAGIC = 0x0A0D0D0A
LINUX_COOKED = 113
EXPECTED_SNAPLEN = 128   # tcpdump -s 128: headers only, as the IPS engine reads them
MIN_ATTACKER_PACKETS = {"portscan": 200, "synflood": 1000, "bruteforce": 100, "httpflood": 500}
MIN_USER_PACKETS = 20
MIN_NORMAL_PACKETS = 100


class PcapError(ValueError):
    pass


@dataclass
class PcapSummary:
    link_type: int
    snaplen: int
    packets: int       # records in the file
    sources: dict      # source address -> packets, as the training code reads them


def _header(path):
    with open(path, "rb") as file:
        header = file.read(24)
    name = Path(path).name
    if len(header) < 24:
        raise PcapError(f"{name}: too short to be a pcap file")
    if struct.unpack("<I", header[:4])[0] == PCAPNG_MAGIC:
        raise PcapError(f"{name}: this is pcapng. Record with tcpdump -w (pcap), "
                        "or convert: tcpdump -r in.pcapng -w out.pcap")
    for order in "<>":
        if struct.unpack(order + "I", header[:4])[0] in PCAP_MAGICS:
            snaplen, link = struct.unpack(order + "II", header[16:24])
            return order, snaplen, link & 0xFFFF
    raise PcapError(f"{name}: not a pcap file")


def _count_records(path, order):
    count = 0
    record = struct.Struct(order + "IIII")
    with open(path, "rb") as file:
        file.seek(24)
        while len(head := file.read(16)) == 16:
            length = record.unpack(head)[2]
            data = file.read(length)
            if len(data) < length:   # cut off mid-packet, e.g. tcpdump was killed
                break
            count += 1
    return count


def summarize(path):
    order, snaplen, link = _header(path)
    if link == LINUX_COOKED:
        raise PcapError(f"{Path(path).name}: recorded with '-i any' (link type 113), which captures "
                        "every packet more than once. Record on the one interface towards the server")
    from ml.dataset import read_pcap   # Hassan's reader: imported here because it needs pandas
    try:
        sources = Counter(packet.src for packet in read_pcap(path))
    except ValueError as error:
        raise PcapError(str(error)) from None
    return PcapSummary(link, snaplen, _count_records(path, order), dict(sources))


def check_session(summary, session):
    """What is wrong with this recording for this session? An empty list means nothing."""
    problems = []
    if summary.link_type != 1:
        problems.append(f"link type is {summary.link_type}, expected 1 (Ethernet)")
    if summary.snaplen != EXPECTED_SNAPLEN:
        problems.append(f"snaplen is {summary.snaplen}, expected {EXPECTED_SNAPLEN} (tcpdump -s 128)")
    stray = sorted(set(summary.sources) - {ATTACKER, USER, SERVER})
    if stray:
        problems.append(f"packets from unexpected addresses: {', '.join(stray)}")
    user = summary.sources.get(USER, 0)
    attacker = summary.sources.get(ATTACKER, 0)
    if session.user_activity and user < MIN_USER_PACKETS:
        problems.append(f"the normal user ({USER}) sent only {user} packets, expected at least {MIN_USER_PACKETS}")
    if session.label == "normal":
        if user + attacker < MIN_NORMAL_PACKETS:
            problems.append(f"the two clients sent only {user + attacker} packets, "
                            f"expected at least {MIN_NORMAL_PACKETS}")
        if session.attacker_activity and attacker < MIN_USER_PACKETS:
            problems.append(f"the attacker machine ({ATTACKER}) sent only {attacker} packets, "
                            f"expected at least {MIN_USER_PACKETS}")
    else:
        needed = MIN_ATTACKER_PACKETS[session.label]
        if attacker < needed:
            problems.append(f"the attacker ({ATTACKER}) sent only {attacker} packets, "
                            f"expected at least {needed}: did the attack run?")
    return problems
