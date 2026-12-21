"""Measures the IPS for the report: time to block, false positives, throughput.

Run as root on Ubuntu, from the project folder:

    sudo /opt/aips-venv/bin/python -m measure.run --detector rules
    sudo /opt/aips-venv/bin/python -m measure.run --detector model --trials 10
    sudo /opt/aips-venv/bin/python -m measure.run --only throughput

Every trial builds its own throwaway network (the same one tests/test_live.py
uses: attacker 10.0.1.10, user 10.0.1.20, server 10.0.2.10), so results do not
depend on what ran before. Writes docs/results/results_<detector>.json and .md;
then run measure/charts.py for the pictures.
"""
import argparse
import datetime
import json
import os
import re
import shutil
import statistics
import sys
import time
from contextlib import contextmanager

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from tests.test_live import ATTACKER, SERVER, USER, Net  # noqa: E402

RESULTS = os.path.join(ROOT, "docs", "results")
ATTACKS = {
    # Lab only. Replace with Ahmad's scripts in attacks/ once they exist.
    "portscan": f"nmap -n -Pn -sS -T4 -p1-10000 {SERVER}",
    "synflood": f"nping --tcp --flags syn -p80 --rate 2000 -c 200000 -H -N {SERVER}",
}
BIG_FILE = "big.bin"
MODEL = None   # set to data/model.joblib when measuring the AI detector


class Lab(Net):
    def wait(self, condition, seconds=8):
        """Like Net.wait, but returns False instead of failing a test."""
        end = time.time() + seconds
        while time.time() < end:
            if condition():
                return True
            time.sleep(0.05)
        return False

    def all_events(self):
        try:
            with open(f"{self.data}/events.jsonl") as file:
                return [json.loads(line) for line in file.read().split("\n")[:-1]]
        except FileNotFoundError:
            return []

    def first(self, type, src):
        return next((e for e in self.all_events() if e["type"] == type and e.get("src") == src), None)


@contextmanager
def lab(work, name, file_mb=0):
    folder = os.path.join(work, name)
    os.makedirs(folder, exist_ok=True)
    if file_mb:
        with open(os.path.join(folder, BIG_FILE), "wb") as file:
            file.truncate(file_mb * 1024 * 1024)
    if MODEL:   # the engine reads the model from its --data folder
        shutil.copy(MODEL, os.path.join(folder, "model.joblib"))
    net = Lab(folder)
    try:
        net.build()
        yield net
    finally:
        net.close()


def start_ips(net, detector, *options):
    # Net.start_ips passes "--detector rules"; a later --detector wins in argparse.
    net.start_ips("--detector", detector, *options)
    if not net.events("stats"):
        raise RuntimeError(f"the IPS did not start; see {net.data}/events.jsonl")


# --- 1. time to block ------------------------------------------------------

def time_to_block(work, detector, trials, keep_timeline):
    rows = []
    for attack, command in ATTACKS.items():
        for trial in range(1, trials + 1):
            with lab(work, f"ttb_{attack}_{trial}") as net:
                start_ips(net, detector, "--block-seconds", "30")
                started = time.time()
                net.start("att", command)
                blocked = net.wait(lambda: net.first("block", ATTACKER), 30)
                alert, block = net.first("alert", ATTACKER), net.first("block", ATTACKER)
                user_ok = sum(net.web("usr") for _ in range(5)) if blocked else None
                time.sleep(2)   # a little traffic after the block, for the timeline chart
                events = net.all_events()
                peak = max((e["pps"] for e in events if e["type"] == "stats"), default=0)
                row = {"attack": attack, "trial": trial, "blocked": bool(blocked),
                       "alert_s": round(alert["time"] - started, 3) if alert else None,
                       "block_s": round(block["time"] - started, 3) if block else None,
                       "label": block["label"] if block else None,
                       "user_pages_ok": user_ok, "peak_pps": peak,
                       "wrong_blocks": sorted({e["src"] for e in events
                                               if e["type"] == "block" and e["src"] != ATTACKER})}
                rows.append(row)
                print(f"  {attack} #{trial}: " + (f"blocked after {row['block_s']} s as {row['label']}"
                                                  if blocked else "NOT blocked within 30 s"))
                if trial == 1 and keep_timeline:
                    keep = [{**e, "time": round(e["time"] - started, 3)} for e in events
                            if e["type"] in ("stats", "alert", "block", "unblock")]
                    with open(os.path.join(RESULTS, f"timeline_{attack}_{detector}.jsonl"), "w") as file:
                        file.writelines(json.dumps(e) + "\n" for e in keep)
    return rows


# --- 2. false positives ----------------------------------------------------

USER_ROUND = (
    # fast clicking: 20 page loads in a row
    f"sh -c 'for i in $(seq 20); do curl -s -m 3 -o /dev/null -w \"%{{http_code}}\\n\" http://{SERVER}/; done'",
    # one large download
    f"curl -s -m 20 -o /dev/null -w '%{{http_code}}\\n' http://{SERVER}/{BIG_FILE}",
    # four downloads at once
    f"sh -c 'for i in 1 2 3 4; do curl -s -m 20 -o /dev/null -w \"%{{http_code}}\\n\" "
    f"http://{SERVER}/{BIG_FILE} & done; wait'",
)


def false_positives(work, detector, seconds):
    with lab(work, "fp", file_mb=20) as net:
        start_ips(net, detector)
        end = time.time() + seconds
        requests = failed = 0
        while time.time() < end:
            for command in USER_ROUND:
                codes = net.run("usr", command).stdout.split()
                requests += len(codes)
                failed += sum(code != "200" for code in codes)
        events = net.all_events()
    about_user = [e for e in events if e.get("src") == USER]
    result = {"seconds": seconds, "user_requests": requests, "user_failed": failed,
              "alerts_on_user": sum(e["type"] == "alert" for e in about_user),
              "blocks_on_user": sum(e["type"] == "block" for e in about_user)}
    print(f"  {requests} requests, {failed} failed, "
          f"{result['alerts_on_user']} false alerts, {result['blocks_on_user']} false blocks")
    return result


# --- 3. throughput and latency ---------------------------------------------

def measure_speed(net, seconds):
    if shutil.which("iperf3"):
        result = net.run("usr", f"iperf3 -c {SERVER} -t {seconds} -J")
        try:
            return json.loads(result.stdout)["end"]["sum_received"]["bits_per_second"] / 1e6, "iperf3"
        except (ValueError, KeyError):
            pass
    result = net.run("usr", f"curl -s -m 60 -o /dev/null -w '%{{speed_download}}' http://{SERVER}/{BIG_FILE}")
    return float(result.stdout or 0) * 8 / 1e6, "curl"


def throughput(work, detector, repeats):
    rows = []
    for setup in ("none", "detect", "block"):
        with lab(work, f"tp_{setup}", file_mb=200) as net:
            if shutil.which("iperf3"):
                net.start("srv", "iperf3 -s")
                time.sleep(0.5)
            if setup != "none":
                start_ips(net, detector, "--mode", setup)
            speeds, tool = [], None
            for _ in range(repeats):
                speed, tool = measure_speed(net, 5)
                speeds.append(round(speed, 1))
            ping = net.run("usr", f"ping -q -c 50 -i 0.1 {SERVER}").stdout
            match = re.search(r"= [\d.]+/([\d.]+)/", ping)
            # A fast transfer can look like a flood to the model. If so, say so.
            user_blocked = bool(net.first("block", USER))
            rows.append({"setup": setup, "tool": tool, "mbps": speeds,
                         "rtt_ms": float(match.group(1)) if match else None,
                         "user_blocked": user_blocked})
            if user_blocked:
                print("  WARNING: the IPS blocked the normal user during this test")
            print(f"  {setup:6}: {statistics.median(speeds):8.1f} Mb/s (median of {repeats}), "
                  f"ping {rows[-1]['rtt_ms']} ms")
    return rows


# --- output ----------------------------------------------------------------

def summary(results):
    lines = [f"# Measured results: `{results['detector']}` detector", "",
             f"Measured {results['date']} on `{results['machine']}`.", ""]
    rows = results.get("time_to_block")
    if rows:
        lines += ["## Time to block", "",
                  "Seconds from starting the attack until the attacker was blocked.", "",
                  "| Attack | Trials | Blocked | Median (s) | Min (s) | Max (s) | First alert, median (s) | Normal user pages OK |",
                  "|---|---|---|---|---|---|---|---|"]
        for attack in ATTACKS:
            mine = [r for r in rows if r["attack"] == attack]
            done = [r["block_s"] for r in mine if r["blocked"]]
            alerts = [r["alert_s"] for r in mine if r["alert_s"] is not None]
            pages = [r["user_pages_ok"] for r in mine if r["user_pages_ok"] is not None]
            if not mine:
                continue
            lines.append(f"| {attack} | {len(mine)} | {len(done)} | "
                         + (f"{statistics.median(done):.2f} | {min(done):.2f} | {max(done):.2f} | "
                            if done else "– | – | – | ")
                         + (f"{statistics.median(alerts):.2f} | " if alerts else "– | ")
                         + (f"{sum(pages)}/{5 * len(pages)} |" if pages else "– |"))
        wrong = sorted({ip for r in rows for ip in r["wrong_blocks"]})
        lines += ["", f"Other sources blocked by mistake: {', '.join(wrong) if wrong else 'none'}.", ""]
    fp = results.get("false_positives")
    if fp:
        lines += ["## False positives", "",
                  f"Normal user only (fast clicking, large and parallel downloads) for {fp['seconds']} s, "
                  "with blocking on.", "",
                  "| Requests | Failed | False alerts | False blocks |", "|---|---|---|---|",
                  f"| {fp['user_requests']} | {fp['user_failed']} | {fp['alerts_on_user']} | {fp['blocks_on_user']} |", ""]
    tp = results.get("throughput")
    if tp:
        base = next((statistics.median(r["mbps"]) for r in tp if r["setup"] == "none"), None)
        lines += ["## Throughput and latency", "",
                  f"Normal user to server, measured with {tp[0]['tool']}.", "",
                  "| Setup | Median Mb/s | vs. no IPS | Ping (ms) |", "|---|---|---|---|"]
        names = {"none": "No IPS", "detect": "IPS, detect only", "block": "IPS, blocking"}
        for r in tp:
            median = statistics.median(r["mbps"])
            ratio = f"{100 * median / base:.0f}%" if base else "–"
            flag = " (normal user was blocked!)" if r.get("user_blocked") else ""
            lines.append(f"| {names[r['setup']]}{flag} | {median:.1f} | {ratio} | {r['rtt_ms']} |")
        lines.append("")
    lines += ["All numbers come from a virtual lab on one laptop; a real network will differ."]
    return "\n".join(lines) + "\n"


def main():
    parser = argparse.ArgumentParser(description="Measure the IPS")
    parser.add_argument("--detector", choices=["rules", "model"], default="rules")
    parser.add_argument("--trials", type=int, default=5, help="attacks of each type")
    parser.add_argument("--fp-seconds", type=int, default=60)
    parser.add_argument("--repeats", type=int, default=5, help="throughput runs per setup")
    parser.add_argument("--only", nargs="+", choices=["ttb", "fp", "throughput"],
                        default=["ttb", "fp", "throughput"])
    parser.add_argument("--work", default="/tmp/aips-measure")
    args = parser.parse_args()
    if os.geteuid() != 0:
        sys.exit("Run as root: the measurements build network namespaces.")
    if args.detector == "model":
        global MODEL
        MODEL = os.path.join(ROOT, "data", "model.joblib")
        if not os.path.exists(MODEL):
            sys.exit(f"No model at {MODEL} yet. Use --detector rules until Hassan's model is ready.")

    os.makedirs(RESULTS, exist_ok=True)
    out = os.path.join(RESULTS, f"results_{args.detector}.json")
    try:
        with open(out) as file:
            results = json.load(file)   # keep parts not measured this time
    except FileNotFoundError:
        results = {}
    results.update(detector=args.detector, date=datetime.date.today().isoformat(),
                   machine=os.uname().release)

    shutil.rmtree(args.work, ignore_errors=True)
    if "ttb" in args.only:
        print("Time to block:")
        results["time_to_block"] = time_to_block(args.work, args.detector, args.trials, True)
    if "fp" in args.only:
        print("False positives:")
        results["false_positives"] = false_positives(args.work, args.detector, args.fp_seconds)
    if "throughput" in args.only:
        print("Throughput:")
        results["throughput"] = throughput(args.work, args.detector, args.repeats)

    with open(out, "w") as file:
        json.dump(results, file, indent=1)
    with open(out.replace(".json", ".md"), "w") as file:
        file.write(summary(results))
    print(f"Wrote {out} and the .md summary. Next: python -m measure.charts")


if __name__ == "__main__":
    main()
