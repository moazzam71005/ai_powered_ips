"""The lab's SSH login target, for the brute-force attack.

    python3 -m lab.services.ssh [--host 0.0.0.0] [--port 22]

It is a small paramiko server, not OpenSSH. A real sshd needs a real account
with a weak password on this computer; this one accepts a single lab login and
has no shell at all. It behaves like OpenSSH where it matters for the traffic:
it announces an OpenSSH banner, makes a failed password wait a little, and
disconnects after 6 failed tries on one connection (OpenSSH's MaxAuthTries),
so a brute-forcer has to reconnect over and over.

Every login attempt is logged as "AUTH_FAIL <client ip> <user>" or "AUTH_OK ...".
"""
import argparse
import logging
import socket
import threading
import time
from functools import lru_cache

import paramiko

from . import Service, run_until_terminated
from ..config import CREDENTIALS, SSH_PORT

MAX_AUTH_TRIES = 6
BANNER = "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13"
IDLE_SECONDS = 60   # a connection that never finishes logging in is dropped

log = logging.getLogger("aips.ssh")


@lru_cache(maxsize=1)
def host_key():
    return paramiko.RSAKey.generate(2048)


class LabLogin(paramiko.ServerInterface):
    """One connection's login rules."""

    def __init__(self, transport, client_ip, fail_delay):
        self.transport = transport
        self.client_ip = client_ip
        self.fail_delay = fail_delay
        self.failures = 0

    def get_allowed_auths(self, username):
        return "password"

    def check_auth_password(self, username, password):
        if (username, password) == CREDENTIALS:
            log.info("AUTH_OK %s %s", self.client_ip, username)
            return paramiko.AUTH_SUCCESSFUL
        time.sleep(self.fail_delay)
        self.failures += 1
        log.info("AUTH_FAIL %s %s", self.client_ip, username)
        if self.failures >= MAX_AUTH_TRIES:
            # Let the client read this last "no" first, then hang up.
            threading.Timer(0.2, self.transport.close).start()
        return paramiko.AUTH_FAILED

    def check_channel_request(self, kind, chanid):
        return paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED   # logging in is all it does


def handle(sock, address, fail_delay):
    transport = paramiko.Transport(sock)
    transport.local_version = BANNER
    transport.add_server_key(host_key())
    try:
        transport.start_server(server=LabLogin(transport, address[0], fail_delay))
        transport.join(IDLE_SECONDS)
    except (paramiko.SSHException, EOFError, OSError):
        pass
    finally:
        transport.close()


def start(host="0.0.0.0", port=SSH_PORT, fail_delay=0.2):
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind((host, port))
    listener.listen(128)
    listener.settimeout(0.2)
    stopping = threading.Event()
    host_key()   # generate it now rather than during the first login

    def accept_loop():
        while not stopping.is_set():
            try:
                sock, address = listener.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            threading.Thread(target=handle, args=(sock, address, fail_delay), daemon=True).start()

    thread = threading.Thread(target=accept_loop, daemon=True)
    thread.start()

    def stop():
        stopping.set()
        thread.join(2)
        listener.close()

    return Service(listener.getsockname()[1], stop)


def main():
    parser = argparse.ArgumentParser(description="The lab's SSH login target")
    parser.add_argument("--host", default="0.0.0.0")
    parser.add_argument("--port", type=int, default=SSH_PORT)
    parser.add_argument("--fail-delay", type=float, default=0.2)
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(message)s")
    run_until_terminated(start(args.host, args.port, args.fail_delay), "ssh")


if __name__ == "__main__":
    main()
