"""Scores are review priorities on a fixed scale, not probabilities."""
import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.neighbors import LocalOutlierFactor

FEATURES = ("new sockets", "upload bytes", "download bytes")
MIN_HISTORY = 12
WEIGHTS = np.array([0.45, 0.30, 0.25])
ALGORITHMS = ("Deviation", "Isolation Forest", "Local Outlier Factor", "Ensemble")


def severity(score):
    for threshold, name in [(85, "Critical"), (70, "High"), (55, "Moderate"), (40, "Low")]:
        if score >= threshold:
            return name
    return "Normal"


class BehaviorModel:
    def __init__(self, history, features=FEATURES):
        self.features = features
        x = np.asarray(history, dtype=float)
        if len(x) < MIN_HISTORY or np.any(x < 0) or not np.isfinite(x).all():
            raise ValueError("Need at least 12 valid baseline windows")
        self.median = np.median(x, axis=0)
        self.scale = np.maximum.reduce([np.median(abs(x-self.median), axis=0) * 1.4826,
                                        self.median * 0.15,
                                        np.array([1 if f == FEATURES[0] else 1024 for f in features])])
        z = (x-self.median) / self.scale
        self.forest = IsolationForest(n_estimators=64, random_state=42).fit(z)
        self.lof = LocalOutlierFactor(n_neighbors=min(10, len(x)-1), novelty=True).fit(z)

    def score(self, observations):
        x = np.asarray(observations, dtype=float)
        z = (x-self.median) / self.scale
        deviations = abs(z)
        # Explicit heuristic mappings keep constant training features usable.
        stat = np.clip((deviations.max(axis=1)-1) * 15, 0, 100)
        forest = np.clip((-self.forest.score_samples(z)-0.40)*300, 0, 100)
        lof = np.clip((-self.lof.score_samples(z)-1)*50, 0, 100)
        components = np.column_stack([stat, forest, lof])
        scores = np.rint(np.column_stack([components, components @ WEIGHTS])).astype(int)
        results = []
        for values, ds, parts in zip(x, deviations, scores):
            index = int(ds.argmax())
            results.append(dict(score=int(parts[-1]), severity=severity(parts[-1]),
                                parts=dict(zip(ALGORITHMS, map(int, parts))),
                                reason=f"{self.features[index]} {values[index]:,.0f}; baseline median "
                                       f"{self.median[index]:,.0f} (largest scaled difference)"))
        return results
