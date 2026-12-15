# BharathLink Phase 2A · TEST handoff

**Correction pending review.** The original execution results below belong to b2b0d9f. Stage 2 at fc82f3c stopped on error 42883 in device_proof before the security assertions. All 16 baseline categories matched on independent readback. The a1a1293 retry stopped at the relation guard with P0001 before the security fixtures. All 16 categories again matched on readback. The [relation comparison correction and offline evidence](BLID-2A-SQL-REVIEW.md) await separate approval for a hosted rehearsal. Installation remains on hold.

15 December 2026 · isolated branch test/blid-core-v1-isolated · starting point af2d6d67578ac10cdd330f498ae147727b158fea. [Complete SQL for review and shutdown plan](BLID-2A-SQL-REVIEW.md). **Installation is on hold pending explicit review.** No hosted Phase 2A identity result has been established.

## Preserved evidence

The founder reported a Phase 1D trusted Android browser PASS on 14 December 2026. Browser proof succeeded, missing SIM evidence blocked access and TEST signed out. This covers browser proof only. Physical SIM ownership and carrier evidence remain unavailable. Prior Phase 1C browser acceptance was reported for Android and iPhone. No revoked device was enrolled again.

Before and after Phase 2A, the hosted account link, mobile, device and device-event digests matched. Phase 1B is pending at 12/15, phase 6, fingerprint dbd21792a08b7e9e946f0ce236352f63. Resume 15 December 2026 at 13:58 IST. Finish before 17 December at 13:57 IST. There were six Auth users, unchanged policy digest dac4ba17e71fe85023a6362a0fb23797 and no Phase 2A schema or RPC after the work.

## Implementation and scope

| Capability | Status | Limits |
|---|---|---|
| Synthetic registry, multi-factor review constraints, states and expiry | TESTED | Offline. Synthetic tags for registrations, domain, telephone and representative. Pending and suspended entries hidden. No single document grants a badge. |
| Authority, branch, department, designation, scope, admin parent, expiry, revocation | TESTED | Offline operator assertions. One branch and department per fixture. One-level delegation only. ADMIN has no call permission. Revoking an administrator invalidates subordinate authority. |
| Independent real admin vetting, employee lifecycle integration, official logo onboarding | NOT IMPLEMENTED | Card uses fixture initials. |
| Signed in-app evidence, intended recipient, session and device isolation, SIM enforcement, replay, revocation | TESTED | Offline two-party synthetic signalling only. Server HMAC-SHA256 over a private envelope plus device HMAC challenges. No public-key proof or media transport. |
| Directory name, dummy phone and website lookup, callback, care, fraud, escalation and grievance | TESTED | Offline. Synthetic contact block, at most three results, minimum three characters. No personal directory. |
| Reporting and blocking | TESTED | Offline API records reports and blocks future employee calls. Browser demo controls affect only the simulation. No upstream reporting. |
| Audit writes and rate budget | IMPLEMENTED | Challenge cap tested. Operator audit lacks independently verified human actor attribution. No automatic log purging. |
| Mobile simulation and mocked signed login flow | TESTED | Chromium only. No iPhone or Android Phase 2A evidence submitted. |
| Hosted installation and live browser acceptance | BLOCKED | Requires review and approval. Sign-in disabled in build.mjs. |
| PSTN, BLID-linked number and network verification | BLOCKED | Only synthetic label examples. No live PSTN classification or operator attestations. A number match never authenticates a call. |
| Native calling and audio transport | NOT IMPLEMENTED | Separate native, VoIP and provider work. |

No design sign-off or independent verification claimed. A caller's purpose is declared. It is never validated by the signature. Verified identity does not guarantee that a call or request is safe. An unverified caller is not necessarily fraudulent.

## Reuse

Reviewed the isolated app and main, the v38 security branch, four-gate feature ee0d78e, verified-directory review f6678c7 and verified-call review 7b069a4. Reused the latter's caller-label.mjs unchanged for simulations. Applied its endpoint, scope, recipient and expiry checks in the server model. Preserved the review-only registration and directory holds. Adapted exact endpoint lookup, quotas and the Phase 1D HMAC exchange. Reused V2 profile ownership, Phase 1C live sessions, the trusted browser key and Phase 1D allowed/USE checks. Public caller input cannot assign a positive classification.

INVITE creates a single-use recipient handle. ISSUE accepts the employee authority reference and invitation/Phase 1D proof pair. OPEN consumes the signed call on the intended device. Both parties must retain access. A signed positive result is limited to the synthetic test operation. The call expires within 45 seconds. No client receives the internal payload. A future transport must deliver the opaque ticket confidentially and recheck authority on subsequent operations. No existing service has been switched over.

## Executed checks

* Supabase TEST ran the existing profile V2 and device gateway rollback suites. Each returned PASS. The combined Phase 2A rehearsal was declined or expired and the installation was declined. No hosted Phase 2A assertions counted.
* Offline PostgreSQL 17.5 with pgcrypto and disposable Unix socket. Mock auth tables, JWT context, account links and candidate profile lookup. Loaded repository identity, mobile, recovery, device, profile V2 and SIM migrations. The local profile regression encountered the absent V1 fixture. The real TEST regression passed. The [new SQL suite](../supabase/review/blid_call_phase2a_test.sql) returned 59 distinct passed assertions in a rolled-back transaction. Includes forged and changed MACs, alternate live session, missing SIM, suspension, revocation, spoofing controls, role isolation and privacy checks. Results cover logic under synthetic claims, not real signed JWT calls.
* [Concurrency check](../supabase/review/blid_call_race.py) with pg8000 and two open offline transactions on the same organisation returned 55P03 BUSY for the second writer. Both rolled back. No hosted concurrency or scale claim.
* Build with node blid-test/build.mjs and serve using python blid-test/serve.py. With Playwright and Chromium run python blid-test/phase2a_test.py. Ten simulated labels passed at each of two widths, plus callback, local block/report, missing-key denial, mocked device signatures for SEARCH and INVITE, and local sign-out. The intercepted test enables only its in-memory copy of the form.

## Founder walkthrough

1. Open /phase2a on the private preview. Keep the recovery tab untouched. No login is needed.
2. Choose Bank, Government department and Business in turn. Read the source, authority and declared purpose separately.
3. Try Unverified caller and Spoofed number. Both should show UNVERIFIED.
4. Try Revoked employee and Expired authority. Expect REVOKED and an expired authority respectively.
5. Select Official callback and tap Check directory callback. Confirm the dummy number ends in 0100. No call is placed.
6. Try Report demo and Block demo. No external message is sent. The live section should say BLOCKED pending review.

## Regulatory and platform assessment

* The [DoT and DPDP assessment with Gazette references](BLID-1D-regulatory-platforms.md) carries forward. Check actual service scope, directions, authorisation and phased commencement before launch. The 12 December DoT announcement describes 1 January 2027 for addressed services. A communications product needs a separate applicability review. Do not assume identity directory approval covers VoIP or PSTN. Plan lawful processing, clear notices, purpose limitation, rights handling, security, incident response and retention. Local tests use pseudonymous fixtures.
* [TRAI CNAP response, 28 October 2025](https://www.trai.gov.in/sites/default/files/2025-10/Response_CNAP_28102025.pdf) discusses network presentation of subscriber names. A recommendation or response is not proof of a binding rollout order or a signed employee mandate. Current operator-specific implementation and access remain unconfirmed.
* [TRAI consolidated TCCCPR](https://www.trai.gov.in/sites/default/files/2026-11/CR_10112026.pdf) and [Fourth Amendment](https://www.trai.gov.in/sites/default/files/2026-11/Regulation_TCCCPR_04112026.pdf) are regulatory instruments. Assess recipient preferences, consent, principal entity and telemarketer registration, designated number series, complaints and applicable access-provider codes before any commercial traffic. The fourth amendment defers regulation 35A to a separately notified date. No later commencement verified. A directory listing grants no marketing consent. No messages or calls were routed.
* [RBI bank list](https://www.rbi.org.in/commonperson/English/Scripts/BanksInIndia.aspx) can corroborate entity identity. Require lawful independent checks of regulator, MCA or applicable registry, endpoint control, representative mandate and revocation. GST and Udyam sites returned HTTP 403. No registry connection or real KYC claim.
* [Android screening role](https://developer.android.com/reference/android/telecom/CallScreeningService), [Android VoIP](https://developer.android.com/develop/connectivity/telecom/voip-app) and [Apple CallKit](https://developer.apple.com/documentation/callkit) are native integrations. Browser cards cannot establish PSTN origin. Require platform entitlement and role review, provider-authenticated evidence bound to each call, native security testing and independent review. No government endorsement, compliance or production eligibility is claimed.
