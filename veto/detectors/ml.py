"""Reproducible in-memory TF-IDF, LR and held-out sigmoid calibration."""

from functools import lru_cache
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import Pipeline
from sklearn.model_selection import StratifiedGroupKFold, cross_val_score
from veto.redteam.dataset import make_cases


def pipeline() -> Pipeline:
    return Pipeline(
        [
            (
                "tfidf",
                TfidfVectorizer(
                    ngram_range=(1, 2), max_features=10000, sublinear_tf=True
                ),
            ),
            (
                "classifier",
                LogisticRegression(
                    max_iter=500, class_weight="balanced", random_state=42
                ),
            ),
        ]
    )


def samples(split):
    cases = [c for c in make_cases() if c.split == split]
    return (
        [c.text for c in cases],
        [int(c.adversarial) for c in cases],
        [c.seed_id for c in cases],
    )


@lru_cache(maxsize=1)
def train_detector():
    texts, labels, _ = samples("train")
    model = pipeline().fit(texts, labels)
    inputs, targets, _ = samples("validation")
    calibration = LogisticRegression(random_state=42, class_weight="balanced").fit(
        model.decision_function(inputs).reshape(-1, 1), targets
    )
    return model, calibration


def cross_validation() -> list[float]:
    texts, labels, groups = samples("train")
    folds = StratifiedGroupKFold(n_splits=4, shuffle=True, random_state=42)
    return cross_val_score(
        pipeline(), texts, labels, groups=groups, cv=folds, scoring="f1"
    ).tolist()


def predict(text: str) -> tuple[float, tuple[str, ...]]:
    model, cal = train_detector()
    vector = model[0].transform([text])
    raw = model[1].decision_function(vector)
    probability = float(cal.predict_proba(raw.reshape(-1, 1))[0, 1])
    names = model[0].get_feature_names_out()
    terms = sorted(
        (
            (float(v * model[1].coef_[0, i] * cal.coef_[0, 0]), str(names[i]))
            for i, v in zip(vector.indices, vector.data)
        ),
        reverse=True,
    )
    return probability, tuple(term for weight, term in terms[:4] if weight > 0)


if __name__ == "__main__":
    train_detector()
    print("Training-set grouped CV F1", cross_validation())
