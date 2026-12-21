"""A tiny DNS-like UDP service: answers every datagram with 100 bytes.

    python3 -m lab.services.udp [--host 0.0.0.0] [--port 53]

It exists so normal traffic contains some UDP (name lookups, in real life).
Without it the only UDP in the recordings would be the UDP port scan, and a
model could learn "UDP means attack".
"""
import argparse
import socket
import threading

from . import Service, run_until_terminated
from ..config import UDP_PORT

REPLY_SIZE = 100


def start(host="0.0.0.0", port=UDP_PORT):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind((host, port))
    sock.settimeout(0.2)
    stopping = threading.Event()

    def serve():
        while not stopping.is_set():
            try:
                data, client = sock.recvfrom(2048)
            except socket.timeout:
                continue
            except OSError:
                return
            # Like DNS: the first two bytes are the transaction id and come back unchanged.
            sock.sendto(data[:2].ljust(2, b"\0").ljust(REPLY_SIZE, b"\0"), client)

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()

    def stop():
        stopping.set()
        thread.join(2)
        sock.close()

    return Service(sock.getsockname()[1], stop)


def main():
    parser = argparse.ArgumentParser(description="The lab's UDP service")
    parser.add_argument("--host", default="0.0.0.0")
    parser.add_argument("--port", type=int, default=UDP_PORT)
    args = parser.parse_args()
    run_until_terminated(start(args.host, args.port), "udp")


if __name__ == "__main__":
    main()
