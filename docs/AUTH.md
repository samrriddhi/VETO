# Local trust boundary

Each random bearer credential maps to one server-defined seeded identity, not a client-provided role. Credentials shorter than 32 characters, duplicates and unknown credentials fail closed. No JWT or enterprise login is provided. Keep .env private and use different operators for requests and reviews.

Health, policy summary and stateless scanners are local diagnostics. Authenticated workflows bind actor and department in the API. Only admin uploads. Auditor and admin review pending requests and quarantines. Approval locks the row, verifies expiry, actor, request digest and current policy, and dispatches once. The requester can read completed results under /tools/history. Rejection closes a request. Quarantined content must be corrected and scanned again.
