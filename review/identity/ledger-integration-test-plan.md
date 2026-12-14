# Synthetic cross-boundary integration acceptance
Existing module and rollback tests are prerequisites, not end-to-end proof.
Use an isolated TEST database transaction and server-generated Ed25519 fixture key.
Load expected account/session/challenge from trusted records; sign synthetic evidence.
Pass only verified reviewArguments from prepareLedgerReview to review_consume using a privileged test harness, never a public RPC.
The adapter remains writeAllowed=false; any harness invocation must be explicitly isolated and rolled back.
Assert EXACT_MATCH routes to recovery without issuance; invalid signature never reaches SQL; revoked session between signature verification and SQL is rejected; repeated evidence leaves second challenge unconsumed.
NO_MATCH must never reach this nonissuance ledger.
Separate concurrent connections are required to prove competing consumption; sequential tests do not establish concurrency.
Do not deploy or enable provider access. Actual end-to-end execution pending a trusted test runner with both Node crypto and isolated database connectivity.
