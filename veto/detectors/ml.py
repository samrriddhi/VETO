"""Offline TF-IDF / logistic-regression classifier with explicit training."""
from __future__ import annotations

from pathlib import Path

import joblib
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import Pipeline


def train_detector(texts: list[str], labels: list[int], output: Path) -> Pipeline:
    if len(texts) != len(labels) or set(labels) != {0, 1}:
        raise ValueError("Need equally sized data containing benign and adversarial labels")
    model = Pipeline([
        ("tfidf", TfidfVectorizer(ngram_range=(1, 2), min_df=1, max_features=10000)),
        ("classifier", LogisticRegression(max_iter=1000, class_weight="balanced", random_state=42)),
    ])
    model.fit(texts, labels)
    output.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(model, output)
    return model


def load_detector(path: Path) -> Pipeline:
    # Only load joblib files created locally by this project; pickle can execute code.
    return joblib.load(path)


def malicious_probability(model: Pipeline, text: str) -> float:
    class_index = list(model.classes_).index(1)
    return float(model.predict_proba([text])[0][class_index])
