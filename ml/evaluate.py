"""Scores predictions and writes the results table and plots."""
from pathlib import Path

import matplotlib
matplotlib.use("Agg")   # write files, no window needed
import matplotlib.pyplot as plt
import numpy as np
from sklearn.metrics import ConfusionMatrixDisplay, accuracy_score, precision_recall_fscore_support

from ips.detector import NORMAL
from ips.engine import Config

THRESHOLD = Config().threshold


def decide(model, rows):
    """What the IPS acts on: an attack below the threshold counts as normal."""
    probabilities = model.predict_proba(rows)
    labels = model.classes_[probabilities.argmax(axis=1)]
    return np.where(probabilities.max(axis=1) >= THRESHOLD, labels, NORMAL)


def false_positive_rate(truth, predicted):
    """Share of normal rows that were called an attack."""
    normal = np.asarray(truth) == NORMAL
    return float((np.asarray(predicted)[normal] != NORMAL).mean())


def metrics_table(truth, predictions):
    """Markdown tables for {method name: predicted labels}."""
    labels = sorted(set(truth), key=lambda label: (label != NORMAL, label))
    lines = ["| Method | Accuracy | False positive rate | Attacks missed |", "|---|---|---|---|"]
    attack = np.asarray(truth) != NORMAL
    for name, predicted in predictions.items():
        missed = (np.asarray(predicted)[attack] == NORMAL).mean()
        lines.append(f"| {name} | {accuracy_score(truth, predicted):.2%} "
                     f"| {false_positive_rate(truth, predicted):.2%} | {missed:.2%} |")
    lines += ["", "| Method | Class | Precision | Recall | F1 | Test rows |", "|---|---|---|---|---|---|"]
    for name, predicted in predictions.items():
        scores = precision_recall_fscore_support(truth, predicted, labels=labels, zero_division=0)
        for label, precision, recall, f1, rows in zip(labels, *scores):
            lines.append(f"| {name} | {label} | {precision:.3f} | {recall:.3f} | {f1:.3f} | {rows} |")
    return "\n".join(lines) + "\n"


def write_report(folder, name, title, notes, truth, predictions, model, features):
    """Writes <name>_metrics.md, <name>_confusion.png and <name>_features.png."""
    folder = Path(folder)
    folder.mkdir(parents=True, exist_ok=True)
    table = metrics_table(truth, predictions)
    (folder / f"{name}_metrics.md").write_text(f"# {title}\n\n{notes}\n\n{table}", encoding="utf-8")

    main_method = next(iter(predictions))
    figure, axes = plt.subplots(figsize=(6.5, 5.5))
    ConfusionMatrixDisplay.from_predictions(
        truth, predictions[main_method], normalize="true", values_format=".1%", cmap="Blues",
        im_kw={"vmin": 0, "vmax": 1}, ax=axes)
    axes.set_title(f"{title}\n{main_method}, share of each true class")
    figure.savefig(folder / f"{name}_confusion.png", dpi=150, bbox_inches="tight")
    plt.close(figure)

    order = np.argsort(model.feature_importances_)
    figure, axes = plt.subplots(figsize=(6.5, 5))
    axes.barh(np.array(features)[order], model.feature_importances_[order])
    axes.set_xlabel("Importance")
    axes.set_title(f"{title}\nWhat the model looks at")
    figure.savefig(folder / f"{name}_features.png", dpi=150, bbox_inches="tight")
    plt.close(figure)
    return table
