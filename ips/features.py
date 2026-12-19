"""Describes how each source has behaved over the last two seconds.

The same code runs live and on the recordings used for training, so the model
sees the same numbers in both places. After changing anything here, rebuild the
dataset and train again.
"""
from collections import defaultdict, deque
from statistics import fmean, pstdev

from .packet import ACK, RST, SYN, TCP, UDP

# The order of the columns in the dataset and the model.
FEATURES = [
    "packet_rate",       # packets sent per second
    "byte_rate",         # bytes sent per second
    "reply_byte_rate",   # bytes received per second: large for real downloads
    "size_mean",         # size of the packets sent
    "size_std",
    "syn_rate",          # connection attempts per second
    "syn_ratio",         # share of sent packets that open a connection
    "ack_ratio",         # share of sent packets with ACK set
    "rst_ratio",         # share of sent packets with RST set
    "unique_ports",      # different destination ports
    "unanswered_ratio",  # share of attempted connections with no SYN-ACK back
    "gap_mean",          # seconds between sent packets
    "gap_std",
    "tcp_ratio",         # protocol mix; what is left over is ICMP and others
    "udp_ratio",
]


class FeatureExtractor:
    WINDOW = 2.0
    MAX_PACKETS = 5000   # per source and direction, so a flood cannot use up memory

    def __init__(self):
        self.sent = self._histories()
        self.received = self._histories()
        self.now = 0.0
        self.next_cleanup = 0.0

    def _histories(self):
        return defaultdict(lambda: deque(maxlen=self.MAX_PACKETS))

    def update(self, packet):
        """Remember one packet, in either direction."""
        self.now = packet.time
        self.sent[packet.src].append(packet)
        self.received[packet.dst].append(packet)
        if self.now >= self.next_cleanup:
            self.next_cleanup = self.now + self.WINDOW
            self._forget_old_sources()

    def _forget_old_sources(self):
        for histories in (self.sent, self.received):
            for ip in [ip for ip, h in histories.items() if h[-1].time < self.now - self.WINDOW]:
                del histories[ip]

    def compute(self, src):
        """The features of one source, as {name: value}."""
        sent, sent_seconds = self._recent(self.sent, src)
        received, received_seconds = self._recent(self.received, src)
        count = len(sent) or 1   # avoids dividing by zero for an unknown source
        sizes = [p.size for p in sent] or [0]
        # With fewer than two packets there is no gap, so use the longest possible one.
        gaps = [b.time - a.time for a, b in zip(sent, sent[1:])] or [self.WINDOW]
        tcp = [p for p in sent if p.proto == TCP]
        syns = [p for p in tcp if p.flags & SYN and not p.flags & ACK]
        attempted = {(p.dst, p.dport, p.sport) for p in syns}
        answered = {(p.src, p.sport, p.dport) for p in received
                    if p.proto == TCP and p.flags & SYN and p.flags & ACK}
        return {
            "packet_rate": len(sent) / sent_seconds,
            "byte_rate": sum(sizes) / sent_seconds,
            "reply_byte_rate": sum(p.size for p in received) / received_seconds,
            "size_mean": fmean(sizes),
            "size_std": pstdev(sizes),
            "syn_rate": len(syns) / sent_seconds,
            "syn_ratio": len(syns) / count,
            "ack_ratio": sum(1 for p in tcp if p.flags & ACK) / count,
            "rst_ratio": sum(1 for p in tcp if p.flags & RST) / count,
            "unique_ports": len({p.dport for p in sent if p.dport}),
            "unanswered_ratio": len(attempted - answered) / (len(attempted) or 1),
            "gap_mean": fmean(gaps),
            "gap_std": pstdev(gaps),
            "tcp_ratio": len(tcp) / count,
            "udp_ratio": sum(1 for p in sent if p.proto == UDP) / count,
        }

    def _recent(self, histories, ip):
        """Packets inside the window, and how many seconds they cover."""
        history = histories.get(ip, ())
        recent = [p for p in history if p.time >= self.now - self.WINDOW]
        if len(recent) == self.MAX_PACKETS:   # older ones were pushed out early
            return recent, max(self.now - recent[0].time, 0.001)
        return recent, self.WINDOW
