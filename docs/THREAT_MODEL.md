# VETO threat model

## Scope
Local demonstration against fictional Kaveri Finserv data. Trust boundary exists
between user prompts, uploaded/retrieved documents, model outputs, and tool calls.

## Assets
Employee records, document classifications, application policies, simulated tool
operations, audit trails.

## Adversary
A user or document author who can supply untrusted text, upload documents within
the size limit, or influence text returned by a tool. The attacker is not assumed
to possess administrator access to the operating system.

## Controls in this prototype
- Rule-based prompt checks and optional locally trained ML classifier.
- Pattern-based redaction and document quarantine.
- Application-level retrieval predicates before vector ranking.
- MCP manifest digests and independent role/argument checks.
- Output URL and canary checks.
- Hash-chained audit primitives.

## Important gaps before production
- No real end-user authentication is connected to the demonstration routes.
- DB RLS policies are not yet installed.
- Presidio and spaCy recognition must be integrated and evaluated.
- Full MCP server transport integration and persistence of approvals remain pending.
- Hash chaining detects modifications only if the reference hash is independently trusted.
- Regex detection misses many indirect, encoded or multilingual attacks.
- The 600-case mutation benchmark measures detector classifications, not attack success.
- A hostile document can still influence a model; prompt delimiting alone is not a security boundary.
- No proof of DPDP Act compliance is claimed.
