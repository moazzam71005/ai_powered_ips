"""Experiment A: the same method on the public CICIDS2017 dataset.

    python -m ml.cicids           # data/cicids2017/*.csv -> docs/results/

This model is only measured, never used in the IPS: its features come from a
different tool and network.
"""
import argparse
import sys
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier

from ips.detector import NORMAL

from .evaluate import THRESHOLD, decide, metrics_table, write_report

# The columns closest to our live features. The destination port is left out on
# purpose: each attack here hit one service, so the port gives the answer away.
COLUMNS = ["Flow Duration", "Total Fwd Packets", "Total Backward Packets", "Flow Packets/s",
           "Flow Bytes/s", "Packet Length Mean", "Packet Length Std", "SYN Flag Count",
           "ACK Flag Count", "RST Flag Count", "Flow IAT Mean", "Flow IAT Std"]
LABELS = {
    "BENIGN": NORMAL, "PortScan": "portscan",
    "FTP-Patator": "bruteforce", "SSH-Patator": "bruteforce",
    "DDoS": "dos", "DoS Hulk": "dos", "DoS GoldenEye": "dos",
    "DoS slowloris": "dos", "DoS Slowhttptest": "dos",
}


def load(path):
    table = pd.read_csv(path, skipinitialspace=True, usecols=[*COLUMNS, "Label"],
                        dtype={c: "float32" for c in COLUMNS})
    table["attack"] = table["Label"]
    table["Label"] = table["Label"].map(LABELS)   # other attacks are out of scope
    return table.replace([np.inf, -np.inf], np.nan).dropna()


def split_in_order(table):
    """Each attack was run in one go, so there are no separate sessions to hold
    out. The closest option: train on the first 70% of each, test on the rest."""
    position = table.groupby("attack").cumcount()
    size = table.groupby("attack")["attack"].transform("size")
    first = position < size * 0.7
    return table[first], table[~first]


def main():
    parser = argparse.ArgumentParser(description="CICIDS2017 experiment")
    parser.add_argument("--data", default="data/cicids2017")
    parser.add_argument("--results", default="docs/results")
    args = parser.parse_args()
    paths = sorted(Path(args.data).glob("*.csv"))
    if not paths:
        sys.exit(f"no .csv files in {args.data}")

    parts = [split_in_order(load(path)) for path in paths]
    known = pd.concat([part[0] for part in parts]).drop_duplicates([*COLUMNS, "Label"])
    every = pd.concat([part[1] for part in parts])
    # Identical flows in both halves would be tested on the answers.
    seen = pd.MultiIndex.from_frame(known[COLUMNS])
    new = every.drop_duplicates([*COLUMNS, "Label"])
    new = new[~pd.MultiIndex.from_frame(new[COLUMNS]).isin(seen)]

    model = RandomForestClassifier(50, min_samples_leaf=5, max_samples=0.3, n_jobs=-1,
                                   class_weight="balanced", random_state=0)
    model.fit(known[COLUMNS].to_numpy(), known["Label"])
    notes = (f"Trained on {len(known):,} different flows, from: "
             + ", ".join(path.name.split(".")[0] for path in paths) + ".\n\n"
             "Split in file order, first 70% of each attack for training. Every attack was "
             "recorded once, so training and test flows come from the same run. That is easier "
             "than a new network.\n\n"
             f"As in the IPS, a flow is an attack when the chance of any attack is at least {THRESHOLD}.\n\n"
             f"## All {len(every):,} test flows\n\n"
             "What the model would meet in practice. Many flows are identical to each other or "
             "to a training flow.\n\n"
             + metrics_table(every["Label"], {"Random Forest": decide(model, every[COLUMNS].to_numpy())})
             + f"\n## Only the {len(new):,} new, different test flows\n\n"
             "Harder for port scans: nearly all scan flows look the same, so only the unusual "
             "ones are left. The plots use these flows.")
    print(notes)
    print(write_report(args.results, "cicids2017", "CICIDS2017 benchmark", notes, new["Label"],
                       {"Random Forest": decide(model, new[COLUMNS].to_numpy())}, model, COLUMNS))


if __name__ == "__main__":
    main()
