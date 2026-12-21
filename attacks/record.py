"""Records labelled sessions: tcpdump on the IPS machine while traffic runs.

    sudo python3 -m attacks.record --list
    sudo python3 -m attacks.record --label normal --label portscan --label synflood
    sudo python3 -m attacks.record --session portscan_03 --force
    sudo python3 -m attacks.record --all --quick        # short versions, for testing the setup

One session: tcpdump starts on the IPS machine's interface towards the server,
the normal user starts browsing, then (after a few seconds, so the recording
shows the quiet before it) the attack starts. When it ends there are a few more
seconds of recording. The file is checked (validate.py) and only then does it
get its final name, data/raw/<label>_<NN>.pcap, with one line added to
data/raw/manifest.csv.

The IPS engine must not be running: it would block the attacker and cut the
recording short.
"""
import argparse
import csv
import os
import signal
import subprocess
import sys
import tempfile
import time
from datetime import datetime
from pathlib import Path

from lab.config import ATTACKER, NS, SRV_IFACE, USER, in_ns

from . import validate
from .files import chown_to_sudo_user, make_dirs
from .sessions import SESSIONS, by_id, scaled

LEAD_IN = 2.0       # recording before anything happens
ATTACK_DELAY = 3.0  # normal traffic alone, before the attack starts
TAIL = 2.0          # recording after the attack ends
GRACE = 30.0        # how long past its time a tool may take to stop on its own
QUICK_SCALE = 0.2
COLUMNS = ["session", "label", "file", "attacker_profile", "user_activity", "attacker_activity",
           "seconds", "packets", "attacker_packets", "user_packets", "bytes", "recorded_at"]


class RecordError(RuntimeError):
    pass


# ---- the real lab ----------------------------------------------------------

class Process:
    """A command running in the background, in its own process group."""

    def __init__(self, argv):
        self._errors = tempfile.TemporaryFile()
        self.stopped = False
        self._process = subprocess.Popen(argv, stdout=subprocess.DEVNULL, stderr=self._errors,
                                         start_new_session=True)

    @property
    def returncode(self):
        return self._process.poll()

    @property
    def stderr_tail(self):
        self._errors.seek(0)
        return self._errors.read()[-500:].decode(errors="replace").strip()

    def wait(self, timeout=None):
        try:
            return self._process.wait(timeout)
        except subprocess.TimeoutExpired:
            return None

    def stop(self):
        """Stop it and everything it started. Safe to call twice."""
        self.stopped = True
        for sig, wait in ((signal.SIGTERM, 5), (signal.SIGKILL, 5)):
            if self._process.poll() is not None:
                break
            try:
                os.killpg(self._process.pid, sig)
            except ProcessLookupError:
                break
            try:
                self._process.wait(wait)
            except subprocess.TimeoutExpired:
                pass


class RealEnvironment:
    """The lab built by lab/lab.sh, reached through `ip netns exec`."""

    def lab_up(self):
        names = subprocess.run(["ip", "netns", "list"], capture_output=True, text=True).stdout
        return all(name in names for name in NS.values())

    def ips_running(self):
        # The IPS engine installs the nftables table "aips" in the IPS machine.
        return subprocess.run(in_ns("ips", "nft", "list", "table", "ip", "aips"),
                              capture_output=True).returncode == 0

    def start_capture(self, path):
        process = Process(in_ns("ips", "tcpdump", "-i", SRV_IFACE, "-s", "128", "-U", "-n",
                                "-Z", "root", "-w", str(path)))
        end = time.monotonic() + 10
        while time.monotonic() < end:
            if process.returncode is not None:
                raise RecordError(f"tcpdump stopped at once: {process.stderr_tail}")
            if os.path.exists(path) and os.path.getsize(path) >= 24:   # the pcap header is written
                return process
            time.sleep(0.05)
        process.stop()
        raise RecordError("tcpdump did not start capturing within 10 seconds")

    def start(self, host, argv):
        return Process(in_ns(host, *argv))

    def sleep(self, seconds):
        time.sleep(seconds)


# ---- one session -----------------------------------------------------------

def _normal_command(activity, seconds):
    return [sys.executable, "-m", "attacks.normal", activity, "--duration", f"{seconds:g}"]


def _write_manifest(out_dir, row):
    path = out_dir / "manifest.csv"
    rows = []
    if path.exists():
        with open(path, newline="") as file:
            rows = [old for old in csv.DictReader(file) if old["session"] != row["session"]]
    rows = sorted(rows + [row], key=lambda r: r["session"])
    with open(path, "w", newline="") as file:
        writer = csv.DictWriter(file, COLUMNS)
        writer.writeheader()
        writer.writerows(rows)
    chown_to_sudo_user(path)


def record_session(session, out_dir=Path("data/raw"), *, force=False, scale=1.0, env=None):
    """Record one session. Returns its manifest row; raises RecordError if it cannot be used."""
    env = env or RealEnvironment()
    if scale != 1.0:
        session = scaled(session, scale)
    out_dir = Path(out_dir)
    final, temp = out_dir / f"{session.id}.pcap", out_dir / f".{session.id}.tmp.pcap"
    if not env.lab_up():
        raise RecordError("the lab is not up: run  sudo bash lab/lab.sh up")
    if env.ips_running():
        raise RecordError("the IPS engine is running in the lab. It would block the attacker and cut the "
                          "recording short: stop it first (Ctrl-C in its terminal)")
    if final.exists() and not force:
        raise RecordError(f"{final} already exists (use --force to record it again)")
    make_dirs(out_dir)
    handles = []

    def start(host, argv):
        handle = env.start(host, argv)
        handles.append(handle)
        return handle

    started = time.time()
    try:
        capture = env.start_capture(temp.resolve())
        handles.append(capture)
        env.sleep(LEAD_IN)
        attack = session.label != "normal"
        user = start("usr", _normal_command(session.user_activity,
                                            session.duration + (ATTACK_DELAY + TAIL if attack else 0)))
        if attack:
            env.sleep(ATTACK_DELAY)
            attacker = start("att", [sys.executable, "-m", "attacks.run", session.label, session.attacker,
                                     "--duration", f"{session.duration:g}"])
        elif session.attacker_activity:
            attacker = start("att", _normal_command(session.attacker_activity, session.duration))
        else:
            attacker = None

        if attacker is not None:
            code = attacker.wait(timeout=session.duration + GRACE)
            if code is None:
                raise RecordError(f"{session.id}: the attacker machine did not finish in time")
            if code != 0:
                what = "attack" if attack else "normal traffic on the attacker machine"
                raise RecordError(f"{session.id}: {what} failed: {attacker.stderr_tail}")
        env.sleep(TAIL)
        code = user.wait(timeout=session.duration + GRACE)
        if code not in (None, 0):
            raise RecordError(f"{session.id}: normal traffic failed: {user.stderr_tail}")
        env.sleep(TAIL)
        capture.stop()

        try:
            summary = validate.summarize(temp)
            problems = validate.check_session(summary, session)
        except validate.PcapError as error:
            summary, problems = None, [str(error)]
        if problems:
            failed_dir = out_dir / "failed"
            make_dirs(failed_dir)
            os.replace(temp, failed_dir / final.name)   # kept, to find out what went wrong
            raise RecordError(f"{session.id} is not usable: " + "; ".join(problems))
        os.replace(temp, final)
        chown_to_sudo_user(final)
        row = {"session": session.id, "label": session.label, "file": final.name,
               "attacker_profile": session.attacker or "", "user_activity": session.user_activity,
               "attacker_activity": session.attacker_activity or "", "seconds": f"{session.duration:g}",
               "packets": summary.packets, "attacker_packets": summary.sources.get(ATTACKER, 0),
               "user_packets": summary.sources.get(USER, 0), "bytes": final.stat().st_size,
               "recorded_at": datetime.fromtimestamp(started).isoformat(timespec="seconds")}
        _write_manifest(out_dir, row)
        return row
    finally:
        for handle in reversed(handles):
            handle.stop()
        if temp.exists():
            temp.unlink()


# ---- command line ----------------------------------------------------------

def _describe(session):
    if session.label == "normal":
        return f"user: {session.user_activity}, attacker machine: {session.attacker_activity or 'idle'}"
    return f"attack: {session.attacker}, user: {session.user_activity}"


def _terminate(*_):
    raise KeyboardInterrupt


def main(argv=None, env=None):
    parser = argparse.ArgumentParser(description="Record labelled sessions (lab only; needs root)")
    parser.add_argument("--list", action="store_true", help="show the plan and exit")
    parser.add_argument("--session", action="append", default=[], metavar="ID", help="e.g. portscan_03")
    parser.add_argument("--label", action="append", default=[], metavar="LABEL",
                        help="every session of a type: normal, portscan, synflood, bruteforce, httpflood")
    parser.add_argument("--all", action="store_true")
    parser.add_argument("--force", action="store_true", help="replace a recording that exists")
    parser.add_argument("--quick", action="store_true", help="short sessions, to test the setup")
    parser.add_argument("--out", default="data/raw")
    args = parser.parse_args(argv)

    if args.list:
        for s in SESSIONS:
            print(f"{s.id:<14} {s.duration:>4g} s   {_describe(s)}")
        return 0
    labels = {s.label for s in SESSIONS}
    for label in args.label:
        if label not in labels:
            parser.error(f"unknown label '{label}' (choose from {', '.join(sorted(labels))})")
    try:
        wanted = {by_id(session_id).id for session_id in args.session}
    except KeyError as error:
        parser.error(f"unknown session {error}")
    chosen = [s for s in SESSIONS if args.all or s.id in wanted or s.label in args.label]
    if not chosen:
        parser.error("choose what to record: --session ID, --label LABEL or --all (see --list)")

    if env is None:
        if os.geteuid() != 0:
            print("Recording needs root: run it with sudo (sudo python3 -m attacks.record ...)", file=sys.stderr)
            return 1
        env = RealEnvironment()
    signal.signal(signal.SIGTERM, _terminate)
    failed = []
    for session in chosen:
        print(f"recording {session.id} ...", flush=True)
        try:
            row = record_session(session, args.out, force=args.force,
                                 scale=QUICK_SCALE if args.quick else 1.0, env=env)
        except RecordError as error:
            print(f"FAILED {session.id}: {error}", flush=True)
            failed.append(session.id)
            continue
        except KeyboardInterrupt:
            print("interrupted: nothing half-written was kept", flush=True)
            return 130
        print(f"recorded {session.id}: {row['packets']} packets, {row['seconds']} s", flush=True)
    if failed:
        print(f"{len(failed)} of {len(chosen)} sessions failed: {', '.join(failed)}", flush=True)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
