# Threat model

Assume hostile questions, uploaded files, retrieved instructions, generated answers and tool proposals. Trust the local operator, configuration, installed packages, model files, OS and database administrator. Keep the demo isolated and use fictional records only.

The server bounds document uploads, scans text before indexing and retains only hashed names and review metadata for rejected files. It rechecks retrieved chunks and marks model proposals tainted. Pinned local MCP contracts, role lists, argument checks, rate windows and separate review constrain execution. The output guard checks identifiers, secret patterns, canaries and active links. Tools never send external mail. Only training notes in data/sandbox are intended for reading.

## Residual risk

- Heuristics miss obfuscation, screenshots, complex PDF rendering, unsupported languages and novel leaks. No OCR or hostile-file process isolation is provided. Use only controlled lab inputs.
- One credential per role cannot identify individual people sharing it. The local operator can read all credentials. No remote deployment, enterprise identity, tenant isolation or protection from host compromise is claimed.
- Manifest hashes detect advertised contract changes, not malicious code behind an unchanged contract. The malicious server is an isolated test fixture.
- The chain covers event type, sanitized payload and predecessor. A privileged writer can truncate or rebuild it. Retain independent checkpoints. DPDP counts describe recorded events and exclude stateless scans.
- Context marking cannot force the model to obey. Output checks cannot catch all transformed secrets. Static test fixtures and small correlated mutation families limit generalization.
