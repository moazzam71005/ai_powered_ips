"""Draws the result charts for the slides from docs/results/*.json.

    python -m measure.charts                     # all charts into docs/results/
    python -m measure.charts --results some/dir

Works on Windows too, so the charts can be redrawn without the lab.
"""
import argparse
import glob
import json
import os
import statistics

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
# Reference palette (validated for colour blindness): slot 1 blue, slot 2 orange.
DETECTOR_COLORS = {"rules": "#257de0", "model": "#f47230"}
DETECTOR_NAMES = {"rules": "Fixed rules (baseline)", "model": "AI model"}
INK, INK_2, GRID, AXIS = "#191919", "#666666", "#e7e7e7", "#c2c2c2"
CRITICAL, WARNING = "#dc3c3d", "#fbb315"
ATTACK_NAMES = {"portscan": "Port scan", "synflood": "SYN flood",
                "bruteforce": "Brute force", "httpflood": "HTTP flood"}

plt.rcParams.update({
    "font.family": ["Segoe UI", "DejaVu Sans", "sans-serif"], "font.size": 11,
    "text.color": INK, "axes.labelcolor": INK_2, "xtick.color": INK_2, "ytick.color": INK_2,
    "axes.edgecolor": AXIS, "axes.spines.top": False, "axes.spines.right": False,
    "axes.spines.left": False, "axes.grid": True, "axes.grid.axis": "y", "grid.color": GRID,
    "axes.axisbelow": True, "figure.dpi": 150, "savefig.bbox": "tight",
})


def load(folder):
    results = {}
    for path in sorted(glob.glob(os.path.join(folder, "results_*.json"))):
        with open(path) as file:
            data = json.load(file)
        results[data["detector"]] = data
    return results


def title(ax, text, sub):
    ax.set_title(f"{text}\n", loc="left", fontsize=13, fontweight="bold", color=INK)
    ax.text(0, 1.02, sub, transform=ax.transAxes, color=INK_2, fontsize=10, va="bottom")


def time_to_block_chart(results, out):
    detectors = [d for d in ("rules", "model") if results.get(d, {}).get("time_to_block")]
    if not detectors:
        return None
    attacks = [a for a in ATTACK_NAMES if any(r["attack"] == a for d in detectors
                                              for r in results[d]["time_to_block"])]
    fig, ax = plt.subplots(figsize=(7, 4))
    width = 0.8 / len(detectors)
    for j, detector in enumerate(detectors):
        rows = results[detector]["time_to_block"]
        for i, attack in enumerate(attacks):
            times = [r["block_s"] for r in rows if r["attack"] == attack and r["blocked"]]
            missed = sum(1 for r in rows if r["attack"] == attack and not r["blocked"])
            centre = i + (j - (len(detectors) - 1) / 2) * width
            if times:
                median = statistics.median(times)
                ax.bar(centre, median, width * 0.85, color=DETECTOR_COLORS[detector],
                       label=DETECTOR_NAMES[detector] if i == 0 else None, zorder=2)
                ax.scatter([centre] * len(times), times, s=22, color=INK, zorder=3,
                           edgecolor="white", linewidth=1)
                ax.annotate(f"{median:.2f} s", (centre, max(times)), xytext=(0, 6),
                            textcoords="offset points", ha="center", fontsize=10, color=INK)
            if missed:
                ax.annotate(f"{missed} not blocked", (centre, 0), xytext=(0, -30),
                            textcoords="offset points", ha="center", fontsize=9, color=CRITICAL)
    ax.set_xticks(range(len(attacks)), [ATTACK_NAMES[a] for a in attacks])
    ax.set_ylabel("seconds from attack start to block")
    ax.tick_params(axis="x", length=0)
    title(ax, "Time to block", "Bar: median. Dots: each trial.")
    ax.margins(y=0.15)
    if len(detectors) > 1:
        ax.legend(frameon=False, loc="lower right", bbox_to_anchor=(1, 1.0), ncol=2, fontsize=10)
    path = os.path.join(out, "time_to_block.png")
    fig.savefig(path)
    plt.close(fig)
    return path


def throughput_chart(results, out):
    detector = next((d for d in ("model", "rules") if results.get(d, {}).get("throughput")), None)
    if not detector:
        return None
    rows = results[detector]["throughput"]
    names = {"none": "No IPS", "detect": "IPS\ndetect only", "block": "IPS\nblocking"}
    fig, axes = plt.subplots(1, 2, figsize=(9, 3.8))
    base = next((statistics.median(r["mbps"]) for r in rows if r["setup"] == "none"), None)
    for i, r in enumerate(rows):
        median = statistics.median(r["mbps"])
        color = AXIS if r["setup"] == "none" else DETECTOR_COLORS[detector]
        axes[0].bar(i, median, 0.6, color=color, zorder=2)
        label = f"{median:.0f} Mb/s" + (f"\n{100 * median / base:.0f}%" if base and r["setup"] != "none" else "")
        axes[0].annotate(label, (i, median), xytext=(0, 4), textcoords="offset points",
                         ha="center", fontsize=10)
        if r["rtt_ms"] is not None:
            axes[1].bar(i, r["rtt_ms"], 0.6, color=color, zorder=2)
            axes[1].annotate(f"{r['rtt_ms']:.2f} ms", (i, r["rtt_ms"]), xytext=(0, 4),
                             textcoords="offset points", ha="center", fontsize=10)
    axes[0].set_ylabel("Mb/s")
    axes[1].set_ylabel("ms")
    for ax in axes:
        ax.set_xticks(range(len(rows)), [names[r["setup"]] for r in rows])
        ax.tick_params(axis="x", length=0)
        ax.margins(y=0.2)
    title(axes[0], "Throughput", f"Median of {len(rows[0]['mbps'])} runs, {rows[0]['tool']}")
    title(axes[1], "Latency", "Average ping round trip")
    fig.tight_layout(w_pad=3)
    path = os.path.join(out, "throughput.png")
    fig.savefig(path)
    plt.close(fig)
    return path


def timeline_chart(path, out):
    """Packets per second around one attack, with the alert and block marked."""
    with open(path) as file:
        events = [json.loads(line) for line in file if line.strip()]
    stats = [e for e in events if e["type"] == "stats"]
    if len(stats) < 2:
        return None
    name = os.path.basename(path)[len("timeline_"):-len(".jsonl")]
    attack, detector = name.rsplit("_", 1)
    fig, ax = plt.subplots(figsize=(8, 3.6))
    ax.plot([e["time"] for e in stats], [e["pps"] for e in stats],
            color=DETECTOR_COLORS.get(detector, "#257de0"), linewidth=2, label="inspected by the IPS")
    drops, previous = [], stats[0]["dropped_total"]
    for e in stats:
        drops.append(max(e["dropped_total"] - previous, 0))
        previous = e["dropped_total"]
    if any(drops):
        ax.plot([e["time"] for e in stats], drops, color="#f47230" if detector != "model" else "#00b894",
                linewidth=2, label="dropped by the firewall")
    # Labels at different heights: the alert and the block are often a fraction of a second apart.
    marks = {"alert": (WARNING, "first alert", 0.97), "block": (CRITICAL, "blocked", 0.80)}
    for kind, (color, text, height) in marks.items():
        first = next((e for e in events if e["type"] == kind), None)
        if first:
            ax.axvline(first["time"], color=color, linewidth=1.5, linestyle="--", zorder=1)
            ax.annotate(f"{text} at {first['time']:.2f} s", (first["time"], height),
                        xycoords=("data", "axes fraction"), xytext=(6, 0), textcoords="offset points",
                        va="top", fontsize=9, color=INK,
                        bbox={"boxstyle": "round,pad=0.2", "fc": "white", "ec": "none", "alpha": 0.85})
    ax.axvline(0, color=INK_2, linewidth=1, zorder=1)
    ax.annotate("attack starts", (0, 1), xycoords=("data", "axes fraction"), xytext=(-4, -4),
                textcoords="offset points", va="top", ha="right", fontsize=9, color=INK_2)
    ax.set_xlabel("seconds since the attack started")
    ax.set_ylabel("packets per second")
    ax.set_ylim(bottom=0)
    ax.set_ylim(top=max(e["pps"] for e in stats + [{"pps": max(drops)}]) * 1.25)
    ax.legend(frameon=False, loc="lower right", bbox_to_anchor=(1, 1.0), ncol=2, fontsize=9)
    title(ax, f"{ATTACK_NAMES.get(attack, attack)}: what the IPS saw", DETECTOR_NAMES.get(detector, detector))
    target = os.path.join(out, f"timeline_{attack}_{detector}.png")
    fig.savefig(target)
    plt.close(fig)
    return target


def main():
    parser = argparse.ArgumentParser(description="Charts of the measured results")
    parser.add_argument("--results", default=os.path.join(ROOT, "docs", "results"))
    args = parser.parse_args()
    results = load(args.results)
    made = [time_to_block_chart(results, args.results), throughput_chart(results, args.results)]
    made += [timeline_chart(p, args.results)
             for p in sorted(glob.glob(os.path.join(args.results, "timeline_*.jsonl")))]
    made = [p for p in made if p]
    if not made:
        print(f"No results in {args.results} yet. Run measure/run.py in the lab first.")
    for path in made:
        print("Wrote", path)


if __name__ == "__main__":
    main()
