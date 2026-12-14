# Identity provider integration boundary — proposed review

TEST only. No production deployment or real BLID issuance. Preserve pending recovery workflow.

1. Authenticate account and validate live session server-side. OTP establishes number control only.
2. Create short-lived, single-use challenge bound to account, session, purpose and provider. Never accept a client-supplied match decision.
3. Authorized provider must establish person identity and a lawful, stable deduplication reference; KYC success alone is not uniqueness evidence. Verify provider authenticity, audience, challenge, freshness and replay protection. Minimize retained data; do not assume Aadhaar access or retain raw Aadhaar numbers.
4. Atomically consume evidence and apply authoritative outcome: NO_MATCH permits issuance only after all release and uniqueness checks; EXACT_MATCH routes to secure recovery without exposing existing BLID; POSSIBLE_MATCH routes to human review; UNKNOWN/UNAVAILABLE stays pending.
5. Bind new BLID to authenticated account in the same transaction; enforce uniqueness and idempotency; never attach existing BLID on OTP alone. Keep mobile/device bindings separate.
6. Existing synthetic ledger is not a real provider adapter. Current status RPC must remain NOT_ISSUED until authorized integration and release approval. No client direct issuance.

Acceptance gates: wrong account/session, revoked session, expired challenge, forged provider response, replay, concurrent duplicate, rollback on account-link failure, provider outage, ambiguous match, recovery takeover, privacy and audit review. Independent concurrency and real provider tests pending. Existing recovery hold must finish before changing shared session guard.
