# Synthetic mobile binding and recovery on TEST

Project `fsdusofbpwdrdvgexxyw` only. Migration `20261214080334` installed the [session gateway](../supabase/sql/blid_mobile_gateway_test.sql) after V2. It reuses [mobile approvals](../supabase/sql/blid_mobile_bindings_isolated_test.sql) and [lost-number recovery](../supabase/sql/blid_account_recovery_isolated_test.sql). Never rerun the installation on this project.

## User flow

Open the root of the private TEST preview, complete local demo onboarding if needed, and open Profile → Identity details & test tools → Phase 1B test login. Sign in with a dedicated TEST account. Expand **Synthetic mobile bindings and recovery** and select **Check mobile bindings**. The two existing Android fixtures start with zero bindings. The separate /check screen remains the signed BLID session test.

The UI accepts only an operator-issued approval reference. Never enter a real phone number, SMS code, JWT or password into that field. The action, BLID and current session must agree with the approval. On a timeout, check status before attempting another action. Confirm the reference and action independently with the TEST operator. No approval is produced by the local demo OTP.

## Operator boundary

- Only synthetic UUIDs stand in for numbers. An authorized TEST harness issues one mobile_approvals record plus the corresponding mobile_approval_scope row in one transaction. Associate the scope with the session that supplied the account evidence. Never accept account identity, proof success or session ownership assertions from browser input. No evidence-issuing endpoint or public table access is provided.
- LINK requires account evidence and separate new-number control evidence. CHANGE also requires ownership of the old binding. UNLINK requires account evidence and cannot remove the last binding. Approvals expire within five minutes and are consumed when applied. Notification intent is recorded in the existing outbox. There is no delivery worker.
- Start a lost-number request with the existing private begin_recovery workflow after trusted intake. No public number lookup or recovery initiation by number is available. The signed-in owner can cancel or complete an eligible request. A pending request freezes ordinary changes. Prior approvals stay unusable after cancellation. The gateway rejects a binding that has changed since approval or request creation.
- Completion requires independent person-match evidence tied to the request and BLID, a 24-hour hold, and separate proof for the new number less than five minutes old. The request expires after 72 hours. Number control alone cannot recover identity. Reassignment never changes the account link. Never reuse evidence across requests.
- The gateway restores a synthetic number binding only. It does not restore access to a locked-out Auth account, reset a password, issue sessions, restore device keys or prove legal identity. For loss of all sign-in factors, stop at trusted manual intake until an authorized independent recovery channel exists. No SMS, identity provider or real-number storage is configured.

## Verification and limits

[The installed regression](../supabase/review/blid_mobile_gateway_test.sql) runs together through ROLLBACK. For a fresh pre-install rehearsal only, substitute the complete migration at the PREINSTALL comment in memory before running that transaction. The test inserts temporary Auth fixtures, invokes profile creation and can advance sequences. Use only in TEST. Do not run fragments.

The rehearsal and installed test passed with generated UUIDs, simulated JWT claims and aged fixture timestamps. Coverage includes LINK, CHANGE, UNLINK, last-number protection, duplicate ownership, wrong session, cross-account denial, expired/future approvals, stale number history, replay, recovery cancellation, approval invalidation, missing evidence, hold and completion. The post-test database retained no mobile state. The two original BLID account links survived. Existing RLS and policy fingerprints matched. The public RPC uses SECURITY INVOKER and a restricted owner. The private helper checks V2 and locks the live session before mutations. The advisor still reported three pre-existing warning categories and one informational category.

The live mobile RPC rejected anonymous and malformed-token STATUS requests with HTTP 401. Automated Chromium exercised UI status, hold and last-number messages using intercepted requests. Signed physical Android acceptance for V2 predates this module. Authenticated mobile operations on Android and elapsed real-time recovery windows have not been tested.

## Android checkpoint · 14 December 2026

The tester reported the first 12 of 15 Phase 1B checks passed on physical Android and both permanent BLIDs stayed unchanged. The server recorded phase 6, PENDING, with hold eligibility on 15 December at 08:27:16.857217 UTC (13:57:16.857217 IST). Use **15 December at 13:58 IST** or later and return before **17 December at 13:57 IST** to allow for the deadline. Resume /phase1b as A. The last three checks remain pending. Do not reset, replay, cancel or backdate the mobile run for device testing.
