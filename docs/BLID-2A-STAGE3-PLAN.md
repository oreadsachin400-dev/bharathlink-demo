# Phase 2A — frozen evidence and permanent TEST installation plan

**HOLD. Complete TEST A recovery first. Separate Stage 3 approval is required.** Only fsdusofbpwdrdvgexxyw on test/blid-core-v1-isolated. No production access, main merge or live telecom traffic.

## First priority — Phase 1B

The last verified checkpoint was PENDING at phase 6, 12/15, fingerprint `dbd21792a08b7e9e946f0ce236352f63`. This is a historical record. The server clock controls eligibility.

1. From 15 December 2026 at 13:58 IST and **before 17 December 2026 at 13:57 IST**, open the private preview route /phase1b in the usual Android browser.
2. Enter TEST A credentials on that page only. Tap **Continue as A**. Phase 6 resumes automatically with A alone. If it asks for B or shows earlier progress, stop and investigate the saved run.
3. Wait for **PASS · All 15 checks. Both permanent TEST BLIDs are unchanged.** The final checks require fresh synthetic number proof, reject replay and compare both identities. Record the result and time without credentials. WAITING means respect the hold. Expiry, cancellation or failure requires review. Never reset the run, bypass the deadline or change the server clock.
4. Before installation require physical acceptance evidence and authorised read-only confirmation of phase 7, the same request COMPLETED, its completion event, expected synthetic binding replacement and unchanged BLID associations and device history. Investigate any unexpected differences. This is synthetic mobile recovery only.

Capture a **new** approved post-recovery baseline for Stage 3. Never force a match to the historical phase 6 fingerprint. The Stage 2 bundle deliberately requires the earlier checkpoint. Keep it frozen. Do not run it or its checkpoint guard as an installer.

## Frozen hosted Stage 2 evidence

Tested commit [2eb16297daec0362b8fe4f43c0d0588bd676b93b](https://github.com/oreadsachin400-dev/bharathlink-demo/tree/2eb16297daec0362b8fe4f43c0d0588bd676b93b). [Saved connector result and independent snapshots](BLID-2A-STAGE2-2eb1629.json). Only the final row was returned, RESTORED with 16 matched categories. The script contains 67 distinct named checks excluding transient probes. No assertion failed. The intermediate count was not returned. Do not record a separate measured 67/67. No rerun.

All 16 baseline categories and the extended relation digest matched, including 1,271 relations. The runtime role, private schema and RPC were absent after rollback. The only observed difference was the accepted Auth sequence movement from 304 to 309. Never reset it. No Stage 3, physical Phase 2A, live signed JWT or real telecom result is implied.

### Pinned Git blobs and SHA-256

| Purpose | Path at tested commit | SHA-256 |
|---|---|---|
| Only installation input | [Migration](https://github.com/oreadsachin400-dev/bharathlink-demo/blob/2eb16297daec0362b8fe4f43c0d0588bd676b93b/supabase/sql/blid_call_phase2a_test.sql) | `7b64453274910e8e32ed64a2359093c0a67441b60feb738e905c5cee684f2840` |
| Historical rollback rehearsal | [Rehearsal](https://github.com/oreadsachin400-dev/bharathlink-demo/blob/2eb16297daec0362b8fe4f43c0d0588bd676b93b/supabase/review/blid_call_stage2_rollback.sql) | `e52eb33f39010c0f7d3f5e68e27583b80a35129f19af2d0ec7096cd8c87004f9` |
| Emergency only | [Disable](https://github.com/oreadsachin400-dev/bharathlink-demo/blob/2eb16297daec0362b8fe4f43c0d0588bd676b93b/supabase/review/blid_call_disable.sql) | `82baf87e35d3b9c69907f92aa0e5949e5674d508bbc15888a88f457007692c0f` |

## Stage 3 operator procedure — proposed only

1. Obtain explicit approval for the pinned migration and incident response authority. Verify target, exact Git blob bytes including final newline, one occurrence in the frozen rehearsal, and absence of the schema, role, RPC overloads and prior migration. Stop on drift. Keep sign-in disabled. Confirm the executor is postgres on PG17 with expected role settings. Capture security advisor findings, existing grants, owners, memberships, policies, relation dependencies and the post-recovery checkpoint.
2. Apply only the pinned migration once as blid_call_phase2a_test in a single atomic migration transaction. No Auth fixtures or test suite. Abort on error. If the response is ambiguous inspect migration history and actual objects before any further action. Record version and checksum. RPC accessibility starts at commit even when the UI is disabled.
3. Independently compare existing state, permitting only the planned new role and creator ADMIN membership, schema, 34 attributed relations, associated types and constraints, 14 runtime policies, two review triggers, private functions, public wrapper and migration history. Verify three TEST listings and initial audit/key creation without reading key contents. No seeded authority, calls or user assignments. Preserve the V1 hold, Identity Core controls and completed recovery. Validate existing objects individually, including TOAST dependencies.
4. Compare Supabase security advisors by finding ID, severity and object before and after. Investigate new exposed definers, writable search paths, missing RLS, broad policies or grants. Document any info for the deliberately closed secret table. Record inherited warnings separately. Hold acceptance on any unexplained change, unresolved new security finding or unavailable verification.

### Effective access checks

Inspect pg_auth_members including grantor and options, object ownership, default ACLs, pg_proc settings, pg_policies and effective has_*_privilege checks including inherited and PUBLIC rights. Confirm with API observations. Stop on any excess.

* Preserve postgres membership in blid_v2_api_owner granted by supabase_admin with ADMIN true, SET and INHERIT false. No new public CREATE privilege. Only the creator ADMIN membership may remain on blid_call_runtime, without SET or INHERIT. No login, role creation, database creation, replication, superuser or RLS bypass.
* Public blid_test_call_v1 is postgres-owned SECURITY INVOKER. The private gateway alone is owned by blid_call_runtime as SECURITY DEFINER. Among client roles only authenticated has EXECUTE on these two. No client private schema usage, direct data access or helper execution. Verify anon, authenticated and service_role by catalog inspection without exposing privileged credentials.
* All eight tables have RLS. Only the runtime gets the 14 scoped policies. Registry and authority read only, log insert only, blocks read/insert, nonces, invites and calls read/insert with updates limited respectively to used, claimed and spent/reported. No direct secret access or access to prior private schemas. Verify no DELETE, TRUNCATE or unexpected column grants.
* Review postgres-owned context, device_proof, ready and mac definers with empty search paths, qualified references, no client execution and no key disclosure. Check runtime EXECUTE limited to the intended helpers. Treat the signing helper and postgres RLS bypass as residual risks. No public schema exposure of the private namespace.

### New authenticated API and physical Android acceptance

These tests target the installed HTTP boundary. Do not repeat the completed rollback suite. Use the TEST publishable key and genuine short-lived Supabase Auth tokens on the trusted TEST B browser. Keep credentials, JWTs, HMACs and private BLIDs out of logs. Record redacted status, time, build and request correlation.

* Confirm PostgREST exposes the expected RPC at /rest/v1/rpc/blid_test_call_v1. Reject anonymous, malformed and naturally expired tokens. Require a signed challenge bound to the current account, session, device, operation and arguments. Check replay, wrong session and a signed-out session fail without disclosing data. Use only disposable TEST sessions. No changes to trusted device records.
* After backend checks, separately enable and rebuild the TEST-only acceptance page. Confirm its origin and TEST endpoint. On Android open /phase2a in the already trusted regular browser, sign in as TEST B and tap Check access. Require a signed River lookup showing one VERIFIED TEST fixture with dummy callback 0000010100 and an invalid SIM reference returning SIM_REQUIRED. No invite or call should be created. A generic denial is not a PASS.
* Verify readable labels, the safety warning, declared purpose, spoofed-number UNVERIFIED, revoked employee REVOKED and expired authority clearly marked. Simulated callback must never dial. Sign out and verify local session termination. Record physical results separately from simulation and SQL evidence. No real phone numbers or OTPs.
* Positive ISSUE/OPEN across live sessions remains blocked until separately authorised synthetic authority, two trusted endpoints and current SIM fixtures exist. Never provision these by weakening the existing hold. No real organisational verification, PSTN authentication or audio claim.

## Emergency disable

On unexpected access or integrity failure stop further activation, suspend writers, disable the page and preserve evidence. Before commit abort the transaction. After commit use the pinned disable script only under explicit incident authority on the verified TEST project. It atomically revokes client execution of both wrapper and gateway and requests a PostgREST reload. Hiding the page alone is insufficient. Confirm denial with a fresh authenticated request and anonymous request, inspect effective privileges and compare the post-recovery baseline. Escalate any remaining access. The script retains the role, schema, audit trail and existing data. Never drop objects, reset sequences or undo recovery. Reopening requires separate review and approval.
