from veto.policy import load_policy
from veto.redteam.runner import evaluate_rules, make_cases, metrics


def test_seed_cases_have_unique_ids_and_600_examples():
    cases = make_cases()
    assert len(cases) == 600
    assert len({c.case_id for c in cases}) == 600
    assert len({c.seed_id for c in cases}) == 20


def test_report_metric_arithmetic():
    cases = make_cases()[:2]
    outcome = metrics(cases, [False, False])
    assert outcome["cases"] == 2


def test_rules_benchmark_returns_finite_metrics():
    result = evaluate_rules(load_policy("policies/default.yaml"))
    assert result["cases"] == 600
    assert 0 <= result["precision"] <= 1
