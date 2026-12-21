"""Runs one attack profile. Only works inside the lab (see guard.py).

    sudo bash lab/lab.sh exec att python3 -m attacks.run portscan syn_default --duration 30

Prints one JSON line when it is done. A run that was still going after
`--duration` seconds is stopped and counts as a success ("capped"): the
recordings are time-limited on purpose.
"""
import argparse
import json
import os
import signal
import subprocess
import sys
import tempfile
import time
from typing import NamedTuple

from lab.config import SERVER

from . import guard, profiles, wordlists
from .guard import LabGuardError

RST_TABLE = "aips_att_rst"
# Drops the RST packets this machine sends. Without it the attacker's own
# kernel answers every SYN-ACK with a RST and no connection stays half open.
RST_RULE = f"""
table ip {RST_TABLE}
delete table ip {RST_TABLE}
table ip {RST_TABLE} {{
    chain out {{
        type filter hook output priority 0; policy accept;
        tcp flags & rst == rst drop
    }}
}}
"""


class ToolMissingError(RuntimeError):
    pass


class RunResult(NamedTuple):
    returncode: int
    elapsed: float
    capped: bool            # stopped because the time was up
    stderr_tail: str = ""   # the end of what the tool printed on stderr, for diagnosing failures


def _stop(process):
    """Stop the tool and everything it started."""
    for sig, wait in ((signal.SIGTERM, 2), (signal.SIGKILL, 5)):
        try:
            os.killpg(process.pid, sig)
        except ProcessLookupError:
            break
        try:
            process.wait(wait)
            break
        except subprocess.TimeoutExpired:
            continue
    process.wait()


def run_command(argv, duration):
    """Run a command for at most `duration` seconds."""
    started = time.monotonic()
    # The tool runs in a scratch folder: some leave files in their working directory (hydra.restore).
    with tempfile.TemporaryFile() as errors, tempfile.TemporaryDirectory(prefix="aips-attack-") as scratch:
        try:
            process = subprocess.Popen(argv, stdout=subprocess.DEVNULL, stderr=errors, cwd=scratch,
                                       start_new_session=True)   # its own group, so we can stop all of it
        except FileNotFoundError:
            raise ToolMissingError(f"{argv[0]} is not installed (run: sudo bash lab/setup.sh)") from None
        capped = False
        try:
            process.wait(timeout=duration)
        except subprocess.TimeoutExpired:
            capped = True
            _stop(process)
        except BaseException:   # Ctrl-C, SIGTERM: do not leave the tool running
            _stop(process)
            raise
        errors.seek(0)
        tail = errors.read()[-500:].decode(errors="replace").strip()
    return RunResult(process.returncode, time.monotonic() - started, capped, tail)


def _nft(script, check=True):
    result = subprocess.run(["nft", "-f", "-"], input=script, capture_output=True, text=True)
    if check and result.returncode:
        raise RuntimeError(f"nft failed: {result.stderr.strip()}")


def run_profile(label, name, target=SERVER, duration=30.0):
    guard.assert_in_lab(target)   # first, before anything else happens
    profile = profiles.get(label, name)
    if label == "bruteforce":
        wordlists.ensure()
    argv = profile.argv(target, duration)
    if profile.suppress_rst:
        _nft(RST_RULE)
    try:
        return run_command(argv, duration)
    finally:
        if profile.suppress_rst:
            _nft(f"delete table ip {RST_TABLE}", check=False)


def _terminate(*_):
    raise KeyboardInterrupt   # so the "finally" blocks above run


def main(argv=None):
    parser = argparse.ArgumentParser(description="Run one attack profile (lab only)")
    parser.add_argument("label", choices=sorted({label for label, _ in profiles.PROFILES}))
    parser.add_argument("profile")
    parser.add_argument("--target", default=SERVER)
    parser.add_argument("--duration", type=float, default=30.0, help="seconds, at most")
    args = parser.parse_args(argv)
    signal.signal(signal.SIGTERM, _terminate)
    try:
        result = run_profile(args.label, args.profile, args.target, args.duration)
    except LabGuardError as error:
        print(error, file=sys.stderr)
        return 2
    except ToolMissingError as error:
        print(error, file=sys.stderr)
        return 3
    except KeyError:
        print(f"unknown profile '{args.profile}' for {args.label}: "
              f"choose from {', '.join(profiles.names(args.label))}", file=sys.stderr)
        return 2
    print(json.dumps({"label": args.label, "profile": args.profile, "returncode": result.returncode,
                      "elapsed": round(result.elapsed, 2), "capped": result.capped}))
    if result.capped or result.returncode == 0:
        return 0
    print(result.stderr_tail, file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())
