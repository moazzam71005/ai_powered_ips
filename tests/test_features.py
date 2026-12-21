"""The feature numbers, checked against traffic small enough to count by hand."""
import pytest

from ips.features import FEATURES, FeatureExtractor
from ips.packet import ACK, ICMP, RST, SYN, TCP, UDP, Packet

CLIENT, SERVER = "10.0.1.10", "10.0.2.10"


def sent(time, dport=80, flags=SYN, size=60, sport=40000, proto=TCP, src=CLIENT):
    return Packet(time, src, SERVER, proto, sport, dport, flags, size)


def reply(time, sport=80, flags=SYN | ACK, size=60, dport=40000):
    return Packet(time, SERVER, CLIENT, TCP, sport, dport, flags, size)


def features(packets, src=CLIENT):
    extractor = FeatureExtractor()
    for packet in packets:
        extractor.update(packet)
    return extractor.compute(src)


def test_one_ordinary_connection():
    f = features([sent(10.0), reply(10.1), sent(10.2, flags=ACK, size=40),
                  sent(10.6, flags=ACK, size=200), reply(10.7, flags=ACK, size=1440)])
    assert list(f) == FEATURES
    assert f["packet_rate"] == 1.5 and f["byte_rate"] == 150 and f["reply_byte_rate"] == 750
    assert f["size_mean"] == 100 and f["size_std"] == pytest.approx(71.18, abs=0.01)
    assert f["syn_rate"] == 0.5 and f["syn_ratio"] == pytest.approx(1 / 3)
    assert f["ack_ratio"] == pytest.approx(2 / 3) and f["rst_ratio"] == 0
    assert f["unique_ports"] == 1 and f["unanswered_ratio"] == 0
    assert f["gap_mean"] == pytest.approx(0.3) and f["gap_std"] == pytest.approx(0.1)
    assert f["tcp_ratio"] == 1 and f["udp_ratio"] == 0


def test_scan_looks_different():
    packets = []
    for port in range(1, 101):
        packets.append(sent(10 + port / 100, dport=port))
        packets.append(reply(10 + port / 100, sport=port, flags=SYN | ACK if port == 80 else RST | ACK))
    packets.append(sent(11.01, flags=RST))
    f = features(packets)
    assert f["unique_ports"] == 100 and f["unanswered_ratio"] == 0.99
    assert f["syn_rate"] == 50 and f["rst_ratio"] == pytest.approx(1 / 101)


def test_protocol_mix():
    f = features([sent(1, proto=UDP, flags=0, dport=53), sent(1, proto=ICMP, flags=0, dport=0)])
    assert f["udp_ratio"] == 0.5 and f["tcp_ratio"] == 0 and f["unique_ports"] == 1


def test_only_the_last_two_seconds_count():
    f = features([sent(1.0, dport=1), sent(5.0, dport=2), sent(6.0, dport=3)])
    assert f["unique_ports"] == 2 and f["packet_rate"] == 1


def test_other_sources_do_not_mix():
    assert features([sent(1.0), sent(1.1, src="10.0.1.20", dport=22)])["unique_ports"] == 1


def test_unknown_source_has_every_feature():
    f = features([sent(1.0)], src="1.2.3.4")
    assert list(f) == FEATURES and f["packet_rate"] == 0


def test_rate_is_right_when_the_history_is_full():
    # 20 000 packets per second: 5000 of them cover a quarter of a second.
    f = features([sent(1 + i / 20000) for i in range(30000)])
    assert f["packet_rate"] == pytest.approx(20000, rel=0.01)


def test_fake_addresses_are_forgotten():
    extractor = FeatureExtractor()
    for i in range(20000):
        extractor.update(sent(1 + i / 1000, src=f"172.16.{i // 250}.{i % 250}"))
    assert len(extractor.sent) < 5000
