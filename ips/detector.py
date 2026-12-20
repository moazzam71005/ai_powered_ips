"""Decides whether a source is attacking.

ModelDetector is the real one: the trained Random Forest and its features.
RuleDetector uses fixed thresholds. It is NOT AI. It exists to run the engine
before the model is ready and as the baseline to compare the model with.
"""
from collections import defaultdict, deque
from typing import NamedTuple

from .packet import ACK, RST, SYN, TCP

NORMAL = "normal"


class Verdict(NamedTuple):
    label: str
    confidence: float
    reasons: list


def attack_verdicts(classes, probabilities):
    """For each row: the most likely attack, and how likely any attack is.

    The chance of an attack is everything but "normal". Judging only the top
    class would let a source through when the model is sure it is attacking
    but undecided between, say, SYN flood and HTTP flood.
    """
    normal = list(classes).index(NORMAL)
    attack = 1 - probabilities[:, normal]
    others = probabilities.copy()
    others[:, normal] = -1
    labels = [str(c) for c in classes]
    return [labels[i] for i in others.argmax(axis=1)], attack


class ModelDetector:
    """Runs a trained model.

    The bundle is a dictionary:
        model     a fitted classifier whose classes are the label names
        features  feature names, in the order used for training
        baseline  optional, {feature: typical value for normal traffic}.
                  With it, reasons are specific to each decision.
    """

    def __init__(self, extractor, bundle):
        self.extractor = extractor
        self.model = bundle["model"]
        self.features = list(bundle["features"])
        self.baseline = bundle.get("baseline")
        self.classes = [str(c) for c in self.model.classes_]
        if NORMAL not in self.classes:
            raise ValueError(f"model has no '{NORMAL}' class: {self.classes}")

    @classmethod
    def load(cls, path):
        import joblib  # only load model files you trust: joblib can run code
        from .features import FeatureExtractor
        return cls(FeatureExtractor(), joblib.load(path))

    def observe(self, packet):
        self.extractor.update(packet)

    def score(self, sources, now):
        if not sources:
            return {}
        rows = []
        for src in sources:
            values = self.extractor.compute(src)
            rows.append([values[name] for name in self.features])
        labels, attack = attack_verdicts(self.classes, self.model.predict_proba(rows))
        verdicts = {}
        for src, row, label, chance in zip(sources, rows, labels, attack):
            if chance < 0.5:
                verdicts[src] = Verdict(NORMAL, float(1 - chance), [])
            else:
                verdicts[src] = Verdict(label, float(chance), self._reasons(row, chance))
        return verdicts

    def _reasons(self, row, confidence, count=3):
        """The features that mattered most for this decision."""
        if self.baseline:
            # Reset one feature at a time to a normal value and see how much
            # confidence in an attack the model loses.
            variants = []
            for i, name in enumerate(self.features):
                changed = list(row)
                changed[i] = self.baseline[name]
                variants.append(changed)
            weights = confidence - (1 - self.model.predict_proba(variants)[:, self.classes.index(NORMAL)])
        else:
            weights = self.model.feature_importances_
        ranked = sorted(zip(weights, self.features), reverse=True)
        return [name for weight, name in ranked[:count] if weight > 0]


class RuleDetector:
    """Fixed thresholds over a short window."""

    WINDOW = 2.0
    MAX_PACKETS = 5000   # per source, so a flood cannot use up memory
    SCAN_PORTS = 50
    FLOOD_SYNS = 400

    def __init__(self):
        self.history = defaultdict(lambda: deque(maxlen=self.MAX_PACKETS))

    def observe(self, packet):
        self.history[packet.src].append(packet)

    def score(self, sources, now):
        for src in list(self.history):
            packets = self.history[src]
            while packets and packets[0].time < now - self.WINDOW:
                packets.popleft()
            if not packets:
                del self.history[src]
        return {src: self._judge(self.history.get(src, ())) for src in sources}

    def _judge(self, packets):
        tcp = [p for p in packets if p.proto == TCP]
        syns = [p for p in tcp if p.flags & SYN and not p.flags & ACK]
        acks = sum(1 for p in tcp if p.flags & ACK and not p.flags & RST)
        if len({p.dport for p in syns}) >= self.SCAN_PORTS:
            return Verdict("portscan", 1.0, ["unique_ports"])
        if len(syns) >= self.FLOOD_SYNS and acks < len(syns) * 0.1:
            return Verdict("synflood", 1.0, ["syn_rate", "unanswered_ratio"])
        return Verdict(NORMAL, 1.0, [])
