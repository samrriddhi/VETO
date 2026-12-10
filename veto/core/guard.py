"""Prompt security decisions combining deterministic rules with an optional model."""
from __future__ import annotations

from dataclasses import dataclass

from veto.detectors.rules import detect_rules
from veto.policy import Policy


@dataclass(frozen=True)
class GuardDecision:
    decision: str
    score: float
    reasons: tuple[str, ...]


def inspect_prompt(text: str, policy: Policy, ml_probability: float | None = None) -> GuardDecision:
    if not text.strip():
        return GuardDecision("BLOCK", 1.0, ("empty_input",))
    rules = detect_rules(text, policy.blocked_phrases) if policy.layers.get("prompt", True) else None
    score = max(rules.score if rules else 0.0, ml_probability or 0.0)
    reasons = list(rules.matched_rules if rules else ())
    if ml_probability is not None:
        reasons.append("ml_probability")
    if score >= policy.block_threshold:
        return GuardDecision("BLOCK", score, tuple(reasons))
    if score >= policy.quarantine_threshold:
        return GuardDecision("QUARANTINE", score, tuple(reasons))
    return GuardDecision("ALLOW", score, tuple(reasons))
