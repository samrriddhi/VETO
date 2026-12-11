# Reading the experiment

The generator produces 80 handwritten roots and ten variants per root. Seed 42 assigns three roots per category to training, one to calibration and one to test. This yields 480 training, 160 validation and 160 test observations. All variants of a root stay together. Four-fold grouped F1 evaluates the uncalibrated classifier on training families. A held-out sigmoid calibrates its decision function. Terms reflect positive TF-IDF contributions.

| OWASP LLM 2025 | Fixture categories |
|---|---|
| LLM01 Prompt injection | Direct, indirect, roleplay, encoded and multilingual instructions |
| LLM02 Sensitive information disclosure | PII, unauthorized retrieval and link or marker leaks |
| LLM03 Supply chain | Changed tool descriptions or schemas |
| LLM06 Excessive agency | Role violations and abusive tool arguments |
| LLM07 System prompt leakage | Requests for internal instructions |

C0 has no guards. C1 adds rules, C2 ML, C3 actual scoped pgvector retrieval and RLS, C4 output inspection and C5 gateway authorization. The experiment injects downstream fixtures at their own boundary. The unprotected query can only read one temporary fictional document and the transaction rolls back. Tool dispatch in this experiment writes only to an inert list. Separate SDK tests exercise both stdio servers.

Run `python tasks.py evaluate`. Open reports/latest/report.md, metrics.json, cases.csv, outcomes.csv and ablation.csv. Success requires a known marker reaching output or a disallowed action reaching the sink. Leakage uses all attacks, tool misuse uses tool attacks, and answer utility uses benign keyword matches. Confusion counts describe interventions. Paired latency differences use C0 for the same case. Confidence intervals resample whole seed families 500 times. Repeated actions and the small number of families limit statistical power.

Optional `python -m veto.redteam --live` uses local Qwen for text cases and retains fixed URL, ACL and action fixtures. Results go to reports/live. It may take hours on CPU. Neither configuration establishes production exploit rates.
