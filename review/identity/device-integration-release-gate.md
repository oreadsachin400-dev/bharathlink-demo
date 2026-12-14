# Device integration release gate — REVIEW ONLY

Status: SECURITY HOLD. No live approval or enrollment.

Reuse existing BLID device approval, session validation and revocation functions; do not expose private approval RPCs. Synthetic identity evidence is not real person verification.

Required before enabling registration:
1. Authorised person-verification provider and deduplication decision NO_MATCH or secure recovery for EXACT_MATCH; UNKNOWN/POSSIBLE_MATCH cannot issue a new BLID.
2. Server-derived account, permanent BLID and live session binding; never accept client trust flags.
3. Fresh single-use challenge bound to account, session, BLID, device public key and purpose; verify possession server-side.
4. Independently authorised first-device trust or existing trusted-device approval, with revocation and expiry rechecked atomically.
5. Preserve existing encryption keys; BLID device registration alone does not establish E2EE trust.
6. Test replay, wrong account/session/key, revoked device, concurrent approval, recovery hold, provider outage and direct RPC denial. Independent audit and explicit release approval required.

Current blockers: real identity provider, independently governed first-device trust, live integration and end-to-end tests. No production change authorised by this document.
