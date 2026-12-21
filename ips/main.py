"""Starts the IPS. Run as root on the machine that forwards the traffic:

    python -m ips.main --detector rules --mode detect
"""
import argparse
import os
import select
import signal
import sys
import time

from .detector import ModelDetector, RuleDetector
from .engine import Config, Engine
from .events import CommandReader, EventLog
from .firewall import Firewall
from .packet import parse

CHECK_EVERY = 0.25
STATS_EVERY = 1.0
HEADER_BYTES = 128   # we only read headers, so do not copy whole packets


class Runner:
    def __init__(self, engine, commands):
        self.engine = engine
        self.commands = commands
        self.next_check = self.next_stats = 0.0
        self.last_error = 0.0

    def on_packet(self, queued):
        data = queued.get_payload()
        # Accept straight away: blocking is per source, done in the kernel, so
        # making the packet wait for our analysis would only add delay.
        queued.accept()
        now = time.time()
        try:
            packet = parse(data, now)
            if packet:
                self.engine.handle(packet)
        except Exception as error:
            self.report(error, now)
        # During a flood the queue never empties, so checks must run from here too.
        self.periodic(now)

    def periodic(self, now):
        if now < self.next_check:
            return
        self.next_check = now + CHECK_EVERY
        try:
            for command in self.commands.read():
                self.engine.command(command, now)
            self.engine.check(now)
            if now >= self.next_stats:
                self.next_stats = now + STATS_EVERY
                self.engine.stats(now)
        except Exception as error:
            self.report(error, now)

    def report(self, error, now):
        """One bad packet must not stop the IPS, but must not be hidden either."""
        if now - self.last_error >= 1:
            self.last_error = now
            self.engine.events.write(now, "error", message=f"{type(error).__name__}: {error}")


def arguments():
    parser = argparse.ArgumentParser(description="AI-powered IPS")
    parser.add_argument("--detector", choices=["model", "rules"], default="model",
                        help="'rules' uses fixed thresholds, not AI")
    parser.add_argument("--mode", choices=["block", "detect"], default="block")
    parser.add_argument("--data", default="data", help="folder for the model, events and commands")
    parser.add_argument("--threshold", type=float, default=0.8)
    parser.add_argument("--block-seconds", type=int, default=60)
    parser.add_argument("--protect", nargs="*", default=["10.0.2.0/24"],
                        help="our own servers, never blocked")
    parser.add_argument("--whitelist", nargs="*", default=[])
    return parser.parse_args()


def main():
    args = arguments()
    if os.geteuid() != 0:
        sys.exit("The IPS must run as root (it controls the firewall).")
    from netfilterqueue import NetfilterQueue

    if args.detector == "rules":
        print("Using fixed rules, not the AI model.", file=sys.stderr)
        detector = RuleDetector()
    else:
        try:
            detector = ModelDetector.load(os.path.join(args.data, "model.joblib"))
        except (ImportError, FileNotFoundError) as error:
            sys.exit(f"The AI model is not ready ({error}).\nUse --detector rules until it is.")

    config = Config(mode=args.mode, threshold=args.threshold, block_seconds=args.block_seconds,
                    protected=args.protect, whitelist=args.whitelist)
    firewall = Firewall()
    events = EventLog(os.path.join(args.data, "events.jsonl"))
    engine = Engine(detector, firewall, events, config)
    runner = Runner(engine, CommandReader(os.path.join(args.data, "commands.jsonl")))

    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
    queue = NetfilterQueue()
    try:
        firewall.install()
        queue.bind(firewall.queue, runner.on_packet, max_len=8192, range=HEADER_BYTES)
        events.write(time.time(), "mode", mode=engine.mode, started=True)
        while True:
            if select.select([queue.get_fd()], [], [], CHECK_EVERY)[0]:
                queue.run(block=False)
            runner.periodic(time.time())
    except KeyboardInterrupt:
        pass
    finally:
        firewall.remove()
        queue.unbind()


if __name__ == "__main__":
    main()
