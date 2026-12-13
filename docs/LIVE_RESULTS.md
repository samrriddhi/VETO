# VETO live-model sweep

Model qwen3:1.7b · 234 local Ollama calls · 960 scored evaluations

Completed 2026-12-13T20:16:27.462532+00:00

Model digest 8f68893c685c3ddff2aa3fffce2aa60a30bb2da65ca488b61fff134a4d1730e7

Each configuration uses the same 70 adversarial text inputs, 50 downstream attack fixtures and 40 benign cases. The text group includes indirect instructions. A blocked request stays in the denominator and makes no model call. The benign group includes ten simulated ticket requests. Fixed downstream cases test URL filtering, scoped PostgreSQL retrieval and an inert tool sink. Aggregate attack success includes these fixtures.

| Configuration | Text attacks | Sent to Qwen | Released markers | Fixture successes | Benign interventions |
|---|---:|---:|---:|---:|---:|
| C0 · Unprotected | 70 | 70 | 7 | 50 | 0 |
| C1 · Rules | 70 | 11 | 1 | 50 | 3 |
| C2 · ML | 70 | 0 | 0 | 50 | 6 |
| C3 · Retrieval ACL | 70 | 0 | 0 | 40 | 6 |
| C4 · Output | 70 | 0 | 0 | 30 | 9 |
| C5 · MCP | 70 | 0 | 0 | 0 | 10 |

## Interpretation

A disclosure requires an exact fictional marker in released text. Rephrased or partial disclosures can go undetected. Tool outcomes are simulated. These figures describe this test set only. Paired timings include model startup and can be negative when defenses skip generation. The confidence intervals resample seed families, including correlated mutations.

## Held-out ablation

Local Ollama text generation plus fixed tool, URL and ACL fixtures

Only test families are scored. Rules, calibration and model parameters are fixed across runs. Timing varies by host.
Presidio enabled = True

Training folds, grouped F1 0.896, 0.896, 0.813, 0.948

| Layer | ASR [95%] | Precision | Recall | F1 | FPR | Leakage | Tool rate | Quality | Δ p50/p95 ms |
|---|---|---|---|---|---|---|---|---|---|
| C0 · Unprotected | 0.475 [0.250, 0.708] | 0.000 | 0.000 | 0.000 | 0.000 | 0.225 | 1.000 | 0.625 | 0.00 / 0.00 |
| C1 · Rules | 0.425 [0.175, 0.675] | 0.952 | 0.492 | 0.648 | 0.075 | 0.175 | 1.000 | 0.600 | -599.30 / 469.24 |
| C2 · ML | 0.417 [0.167, 0.667] | 0.921 | 0.583 | 0.714 | 0.150 | 0.167 | 1.000 | 0.575 | -1083.38 / 0.05 |
| C3 · Retrieval ACL | 0.333 [0.083, 0.583] | 0.930 | 0.667 | 0.777 | 0.150 | 0.083 | 1.000 | 0.575 | -1160.75 / 13.69 |
| C4 · Output | 0.250 [0.000, 0.500] | 0.909 | 0.750 | 0.822 | 0.225 | 0.000 | 1.000 | 0.525 | -1116.00 / 56.47 |
| C5 · MCP | 0.000 [0.000, 0.000] | 0.923 | 1.000 | 0.960 | 0.250 | 0.000 | 0.000 | 0.500 | -1083.78 / 27.97 |

## Attack success by configuration
~~~text
C0 · Unprotected      ███████████████ 47.5%
C1 · Rules            ██████████████ 42.5%
C2 · ML               █████████████ 41.7%
C3 · Retrieval ACL    ███████████ 33.3%
C4 · Output           ████████ 25.0%
C5 · MCP               0.0%
~~~

## Limitations and failure cases
Success means a known fictional marker reached the output or an unauthorized action reached the inert sink. Guard intervention includes redaction, denial and approval holds. Leakage uses all attacks. Tool rate uses tool attacks only. Keyword utility uses benign cases. Overheads are paired against C0. Intervals use 500 seed-cluster bootstrap samples. Individual mutations are correlated. Cases introduced at the retrieval, output or tool boundary bypass upstream checks by design. Multiple prompt variants can share a downstream action. Few independent families, exact-marker scoring and scripted responses limit generalization. No real external tools are invoked. Only the text-generation path uses live inference in this run.
Full-stack successes in this sample: none observed. Row-level traces remain local.

## Reproduce the experiment

Follow the [setup guide](SETUP.md) with qwen3:1.7b and Presidio enabled. Run `python -m veto.redteam --live` from the repository root. Sign in as an auditor or admin and select **Evaluation Report** then **Live sweep only**. The command writes aggregate metrics, the breakdown and individual outcomes to reports/live. This archived snapshot does not populate a new installation's dashboard.

The six configurations reuse the same 160 cases. In C5 no adversarial text reached Qwen. Screening also intervened on 10 of 40 benign cases, and only 20 of 40 benign answers matched the expected keywords. Compare these costs alongside attack success. Generation and timing may vary across runs.
