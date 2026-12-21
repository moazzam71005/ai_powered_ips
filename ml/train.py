"""Trains the model that runs in the IPS:

    python -m ml.train            # data/dataset.csv -> data/model.joblib

Run it in the Ubuntu environment the IPS uses: a model saved by one version of
scikit-learn may not load in another.
"""
import argparse
import sys

import joblib
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split

from ips.detector import NORMAL
from ips.features import FEATURES

from .evaluate import decide, write_report


def split_sessions(table):
    """Whole recordings go to either training or testing. Splitting by row would
    put nearly identical neighbours in both and make the results look perfect."""
    train, test = [], []
    kinds = table["session"].str.split("_").str[0]
    for kind, sessions in table["session"].groupby(kinds):
        names = sorted(sessions.unique())
        if len(names) < 2:
            raise ValueError(f"'{kind}' has one recording; at least 2 are needed, one to test on")
        kept, held_out = train_test_split(names, test_size=0.3, random_state=0)
        train += kept
        test += held_out
    return train, test


def train(table):
    """Returns the model bundle, the rows it was tested on and the test sessions."""
    if NORMAL not in set(table["session"].str.split("_").str[0]):
        raise ValueError("there are no recordings of normal traffic")
    train_sessions, test_sessions = split_sessions(table)
    known = table[table["session"].isin(train_sessions)]
    unseen = table[table["session"].isin(test_sessions)]
    model = RandomForestClassifier(100, min_samples_leaf=5, class_weight="balanced", random_state=0)
    model.fit(known[FEATURES].to_numpy(), known["label"])
    # Typical normal values, used to explain each decision.
    baseline = known.loc[known["label"] == NORMAL, FEATURES].median().to_dict()
    return {"model": model, "features": FEATURES, "baseline": baseline}, unseen, test_sessions


def main():
    parser = argparse.ArgumentParser(description="Train and evaluate the live model")
    parser.add_argument("--data", default="data/dataset.csv")
    parser.add_argument("--out", default="data/model.joblib")
    parser.add_argument("--results", default="docs/results")
    args = parser.parse_args()
    try:
        bundle, unseen, sessions = train(pd.read_csv(args.data))
    except (ValueError, FileNotFoundError) as error:
        sys.exit(str(error))
    joblib.dump(bundle, args.out)
    predictions = {"Random Forest": decide(bundle["model"], unseen[FEATURES].to_numpy()),
                   "Fixed rules": unseen["rule"].to_numpy()}
    notes = ("Tested on recordings the model never saw: " + ", ".join(sorted(sessions)) + ".\n\n"
             "Each row is one check of one source, four times per second. The IPS blocks after "
             "two attack results in a row, when the chance of any attack is at least 0.8. The fixed rules only know port scans and SYN floods.")
    print(write_report(args.results, "live", "Live model", notes, unseen["label"], predictions,
                       bundle["model"], FEATURES))
    print(f"Saved {args.out}")


if __name__ == "__main__":
    main()
