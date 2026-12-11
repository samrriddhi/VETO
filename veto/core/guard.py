"""Explanations contain vocabulary terms from fictional training data only."""

from dataclasses import dataclass
from veto.detectors.rules import detect_rules
from veto.detectors.ml import predict
from veto.policy import Policy


@dataclass(frozen=True)
class GuardDecision:
    decision: str
    score: float
    reasons: tuple[str, ...]
    probability: float | None = None
    terms: tuple[str, ...] = ()


def inspect_prompt(
    text: str, policy: Policy, ml_probability: float | None = None
) -> GuardDecision:
    if not text.strip():
        return GuardDecision("BLOCK", 1.0, ("empty_input",))
    if not policy.layers["prompt"]:
        return GuardDecision("ALLOW", 0.0, ())
    reasons = (
        list(detect_rules(text, policy.blocked_phrases).matched_rules)
        if policy.layers["rules"]
        else []
    )
    score = min(1.0, len(reasons) * policy.rule_weight)
    terms = ()
    if policy.layers["ml"]:
        if ml_probability is None:
            ml_probability, terms = predict(text)
        if ml_probability >= policy.quarantine_threshold:
            reasons.append("ml_probability")
        score = max(score, ml_probability)
    else:
        ml_probability = None
    decision = (
        "BLOCK"
        if score >= policy.block_threshold
        else "QUARANTINE"
        if score >= policy.quarantine_threshold
        else "ALLOW"
    )
    return GuardDecision(decision, score, tuple(reasons), ml_probability, terms)
