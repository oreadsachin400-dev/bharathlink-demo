# Calling verifier review handoff
Task BL-DEV-20261217-049. Review only; no release approval.
Base 853345f6efdbb4c68bb65f4df512f50d09662de5.
CI checkpoint ac8a89c25c883de517008ea7548985328ff666c5, run 49994387575, job 154105424864: all three test scripts successful (9 fingerprint, 14 signature, 12 mocked gateway assertions).
Existing KYC reference: review/bl-kyc-session-20261217-212, tests/kyc212/signature.py and durable_policy.py. Do not replace or deploy them without separate review.

## Authentication contract
- verifySession receives the original bearer on a trusted server boundary, never client-supplied decoded claims.
- Require cryptographic verification against pinned TEST issuer, authenticated audience, approved ES256 key policy, expiry and valid subject/session UUIDs; reject anonymous accounts.
- Key policy unavailable, expired, invalidated or rolled back: deny. No fallback to unverified claims.
- Hosted transport and deployment are not selected or approved. If cross-process, require authenticated confidential transport, bounded requests, no bearer logging and fail-closed timeout behavior.
- loadChallenge must return authoritative immutable context and public key scoped to verified subject/session/nonce. Do not accept client context.
- Database must independently enforce live session, approval, expiry and atomic one-use consumption. Restricted role and final release hold remain unchanged.
- Do not grant new database privileges or expose an HTTP endpoint from this branch.

## Required next evidence
Contract tests for malformed claims, wrong issuer/audience, expired claims, anonymous user, unavailable verifier, timeout, stale key policy and cross-session substitution. Mock tests do not establish cryptographic or deployment assurance.
Latest agent handoff and central register location unconfirmed. This file is a branch handoff, not a replacement master register.
Next action: implement fail-closed claim boundary checks and isolated tests without activating the gateway.
