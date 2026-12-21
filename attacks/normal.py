"""Normal traffic: what a legitimate user does. Run on the lab's user machine
(and on the attacker's machine too, in the recordings labelled "normal").

    sudo bash lab/lab.sh exec usr python3 -m attacks.normal browse --duration 60

Activities:
    browse        load a page and its images, read for a few seconds, repeat
    fast_clicks   the same, but clicking through pages quickly
    download      large files, one after another, at a realistic speed
    chatter       name lookups (UDP), a ping now and then, an occasional SSH login
    mixed         browse and chatter at the same time

The hard cases are on purpose. A model must not learn that "busy" or "fast"
means attack, so there are heavy downloads and fast clicking among the normal
traffic, and some UDP and ICMP among it as well.
"""
import argparse
import json
import random
import re
import signal
import socket
import subprocess
import sys
import threading
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from http.client import HTTPConnection

from lab.config import CREDENTIALS, HTTP_PORT, SERVER, SSH_PORT, UDP_PORT

from . import guard
from .guard import LabGuardError

PAGES = 20
DOWNLOAD_MB = (10, 50)        # size of each download
DOWNLOAD_RATE_MB = (5, 20)    # speed in MB/s: a busy but ordinary connection, not a cable
CHUNK = 64 * 1024
ASSET_CONNECTIONS = 4         # a browser fetches a page's files over a few connections


class Context:
    """What an activity needs: where to go, a random source, a clock and counters."""

    def __init__(self, duration, target, port, seed, think_scale, udp_port, ssh_port):
        self.target, self.port, self.udp_port, self.ssh_port = target, port, udp_port, ssh_port
        self.rng = random.Random(seed)
        self.think_scale = think_scale
        self.deadline = time.monotonic() + duration
        self.stats = Counter()
        self._lock = threading.Lock()

    def running(self):
        return time.monotonic() < self.deadline

    def count(self, key, amount=1):
        with self._lock:
            self.stats[key] += amount

    def pause(self, low, high):
        """A person thinking: a random wait, never past the end of the session."""
        wait = self.rng.uniform(low, high) * self.think_scale
        time.sleep(max(0.0, min(wait, self.deadline - time.monotonic())))

    def connection(self):
        return HTTPConnection(self.target, self.port, timeout=10)

    def get(self, path, connection):
        """One request; returns the body, or b"" if it failed."""
        try:
            connection.request("GET", path)
            body = connection.getresponse().read()
        except (OSError, ValueError):
            self.count("errors")
            connection.close()   # the next request on it reconnects
            return b""
        self.count("requests")
        self.count("bytes", len(body))
        return body


def load_page(ctx):
    """Open a random page, then fetch its files over a few connections."""
    main = ctx.connection()
    html = ctx.get(f"/page/{ctx.rng.randint(1, PAGES)}", main).decode(errors="replace")
    main.close()
    assets = re.findall(r'(?:src|href)="(/static/[^"]+)"', html)

    def fetch(paths):
        connection = ctx.connection()
        for path in paths:
            ctx.get(path, connection)
        connection.close()

    if assets:
        with ThreadPoolExecutor(ASSET_CONNECTIONS) as pool:
            list(pool.map(fetch, [assets[i::ASSET_CONNECTIONS] for i in range(ASSET_CONNECTIONS)]))


def browse(ctx):
    while ctx.running():
        load_page(ctx)
        ctx.pause(1, 5)


def fast_clicks(ctx):
    while ctx.running():
        load_page(ctx)
        ctx.pause(0.05, 0.3)


def download(ctx):
    while ctx.running():
        megabytes = ctx.rng.randint(*DOWNLOAD_MB)
        rate = ctx.rng.uniform(*DOWNLOAD_RATE_MB) * 1024 * 1024
        connection = ctx.connection()
        started = time.monotonic()
        received = 0
        try:
            connection.request("GET", f"/download/{megabytes}mb.bin")
            response = connection.getresponse()
            while ctx.running():
                chunk = response.read(CHUNK)
                if not chunk:
                    ctx.count("requests")
                    break
                received += len(chunk)
                ctx.count("bytes", len(chunk))
                # Reading no faster than `rate` makes TCP slow the server down to match.
                ahead = received / rate - (time.monotonic() - started)
                if ahead > 0:
                    time.sleep(min(ahead, max(0.0, ctx.deadline - time.monotonic())))
        except (OSError, ValueError):
            ctx.count("errors")
        finally:
            connection.close()


def _lookup(ctx):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(1)
        sock.sendto(ctx.rng.randbytes(2) + b"\x01\x00\x00\x01lookup", (ctx.target, ctx.udp_port))
        try:
            sock.recvfrom(512)
            ctx.count("udp")
        except OSError:
            ctx.count("errors")


def _ping(ctx):
    try:
        subprocess.run(["ping", "-c1", "-W1", ctx.target], capture_output=True, timeout=5)
        ctx.count("pings")
    except (OSError, subprocess.SubprocessError):
        ctx.count("errors")


def _ssh_login(ctx):
    import paramiko   # only chatter needs it
    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    try:
        client.connect(ctx.target, ctx.ssh_port, *CREDENTIALS, allow_agent=False, look_for_keys=False,
                       timeout=5, banner_timeout=5, auth_timeout=5)
        ctx.count("ssh_logins")
    except (OSError, paramiko.SSHException):
        ctx.count("errors")
    finally:
        client.close()


def chatter(ctx):
    now = time.monotonic()
    due = {"udp": now, "ping": now + 5 * ctx.think_scale, "ssh": now + 10 * ctx.think_scale}
    while ctx.running():
        now = time.monotonic()
        if now >= due["udp"]:
            _lookup(ctx)
            due["udp"] = time.monotonic() + ctx.rng.uniform(1, 3) * ctx.think_scale
        if now >= due["ping"]:
            _ping(ctx)
            due["ping"] = time.monotonic() + 5 * ctx.think_scale
        if now >= due["ssh"]:
            _ssh_login(ctx)
            due["ssh"] = time.monotonic() + 10 * ctx.think_scale
        time.sleep(0.02)


def mixed(ctx):
    threads = [threading.Thread(target=activity, args=(ctx,)) for activity in (browse, chatter)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()


ACTIVITIES = {"browse": browse, "fast_clicks": fast_clicks, "download": download,
              "chatter": chatter, "mixed": mixed}


def run_activity(name, duration, target=SERVER, port=HTTP_PORT, seed=None, think_scale=1.0,
                 udp_port=UDP_PORT, ssh_port=SSH_PORT):
    """Do one activity for `duration` seconds. Returns what it did, as counts."""
    activity = ACTIVITIES[name]
    ctx = Context(duration, target, port, seed, think_scale, udp_port, ssh_port)
    activity(ctx)
    return {"activity": name, **{key: ctx.stats[key] for key in
                                  ("requests", "bytes", "errors", "udp", "pings", "ssh_logins")}}


def _terminate(*_):
    raise KeyboardInterrupt


def main(argv=None):
    parser = argparse.ArgumentParser(description="Normal traffic (lab only)")
    parser.add_argument("activity", choices=sorted(ACTIVITIES))
    parser.add_argument("--duration", type=float, default=60.0, help="seconds")
    parser.add_argument("--seed", type=int)
    parser.add_argument("--target", default=SERVER)
    args = parser.parse_args(argv)
    try:
        guard.assert_in_lab(args.target)
    except LabGuardError as error:
        print(error, file=sys.stderr)
        return 2
    signal.signal(signal.SIGTERM, _terminate)
    print(json.dumps(run_activity(args.activity, args.duration, args.target, seed=args.seed)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
