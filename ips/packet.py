"""Turns raw IPv4 bytes into the Packet objects the rest of the IPS works with."""
import socket
import struct
from typing import NamedTuple, Optional

ICMP, TCP, UDP = 1, 6, 17
FIN, SYN, RST, PSH, ACK = 0x01, 0x02, 0x04, 0x08, 0x10


class Packet(NamedTuple):
    time: float   # seconds since the epoch
    src: str
    dst: str
    proto: int    # 1 ICMP, 6 TCP, 17 UDP
    sport: int    # 0 when the packet has no ports
    dport: int
    flags: int    # TCP flags, 0 for anything else
    size: int     # total IP length in bytes


def parse(data: bytes, time: float) -> Optional[Packet]:
    """Parse an IPv4 packet. Returns None if it is not valid IPv4."""
    if len(data) < 20 or data[0] >> 4 != 4:
        return None
    header = (data[0] & 0x0F) * 4
    if header < 20 or len(data) < header:
        return None
    size, = struct.unpack_from("!H", data, 2)
    fragment_offset = struct.unpack_from("!H", data, 6)[0] & 0x1FFF
    proto = data[9]
    sport = dport = flags = 0
    # Only the first fragment carries the port numbers.
    if proto in (TCP, UDP) and fragment_offset == 0 and len(data) >= header + 4:
        sport, dport = struct.unpack_from("!HH", data, header)
        if proto == TCP and len(data) >= header + 14:
            flags = data[header + 13]
    return Packet(time, socket.inet_ntoa(data[12:16]), socket.inet_ntoa(data[16:20]),
                  proto, sport, dport, flags, size)
