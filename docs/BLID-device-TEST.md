# Phase 1C · Browser device trust on TEST

Project `fsdusofbpwdrdvgexxyw`, isolated branch `test/blid-core-v1-isolated`. Migration `20261214083330` is installed. Never reapply it. The Android runner uses only TEST B. Leave A's mobile recovery on /phase1b alone.

## Design and boundaries

The [original device module](../supabase/sql/blid_devices_isolated_test.sql) already checked token reuse, approval expiry, bootstrap history, ownership and active approvers. It invalidates pending approvals and records events. Its UUID evidence by itself did not prove possession or restrict a request to a signed session. Messaging uses different device keys and storage. No messaging keys or production app services are touched.

The [gateway](../supabase/sql/blid_device_gateway_test.sql) derives the subject and synthetic BLID from the installed V2 gateway and checks the live Auth session, user, non-revoked refresh token and active recovery state. It serializes decisions using the existing lock, denies operations during a pending mobile recovery for that BLID, and reuses device_is_active and apply_device_approval. The public endpoint is an invoker owned by the existing non-login role. The private definer has a fixed empty search path. The new tables have RLS and no client grants. No client can directly issue approvals or invoke the private operator decision.

ENROLL returns one fresh symmetric secret once over HTTPS. The client imports it as a non-exportable Web Crypto HMAC-SHA-256 key stored in origin-scoped IndexedDB. The server retains the shared key in the restricted device_keys table. Avoid logging or inspecting enrollment response bodies. This design relies on the privileged database boundary, the browser origin and trusted scripts. It does not establish hardware attestation, resistance to a compromised browser or protection against a privileged database compromise. A new browser profile is a new device. Never clear the trusted profile's site data unintentionally.

The signed message covers protocol, project, BLID, Auth user, session, actor, operation, target and a one-use 60-second nonce. An invalid MAC consumes the matching challenge. A request for additional trust lasts five minutes and requires a different live session on an already active device for that BLID. A UUID alone grants nothing. An operator cannot bootstrap again after any device history. There is no public RECOVER operation. Loss of the only trusted browser requires separately authorized recovery. A device cannot revoke itself. A revoked device cannot re-register the same key or use an outstanding challenge. Revoking device trust does not globally sign out Supabase or change access rules for existing V2 and mobile APIs. The inherited revocation primitive also retires outstanding mobile approvals for the same BLID, including expired unused ones. It never advances the Android run or cancels A's recovery.

## Physical Android steps

1. On the private preview open /phase1c in regular Chrome on the first Android device. Sign in as TEST B and tap **Request device trust**. An unknown device must be denied inventory access. Verify the page displays a public request UUID and WAITING. Keep this session signed in.
2. Only for the first device, confirm that complete public UUID through the independent operator channel. Never send credentials, keys, login screenshots or tokens. If more than five minutes pass, request trust again on the same device. The key and public ID stay the same. Refresh after approval.
3. Open the same route in a separate regular browser profile on a second Android device. Sign in separately as TEST B and request trust. On the trusted device compare the complete ID directly with the second screen and approve it. Confirm both browsers show two active entries.
4. From the first device revoke only the second ID. Confirm that ID is marked revoked on the first. On the second choose **Check revoked access**. Require denial with a live B session and verify the first device still lists one active device. A denial alone cannot identify the cause; compare both screens. Sign out of both sessions.
5. Sign back in on the original profile and refresh to check key persistence. Report just result labels and the current step. A changed preview origin will not have access to the original IndexedDB key.

## Operator procedure

Require independent confirmation from the authorized TEST owner identifying B and the full public request ID on their first screen. Never approve an arbitrary pending row or rely on password sign-in alone. In the TEST project verify the account-to-BLID mapping, absence of any prior devices and pending recovery, and the exact fresh request with a live session. Query only non-secret metadata. With that confirmation, call the private function as the trusted operator using bound UUIDs:

```sql
select blid_core_v1_test.device_decide(
  $1::uuid, 'BOOTSTRAP', null, $2::uuid, null
);
```

Parameter 1 is the independently checked TEST B BLID, parameter 2 the confirmed public request ID. Require DEVICE_REGISTERED and verify exactly one active matching row and corresponding event. DENIED means stop and recheck eligibility. Never manufacture an approval, change an expiry or use the operator procedure to add subsequent devices.

## Verification record

The [rollback suite](../supabase/review/blid_device_gateway_test.sql) ran before installation with the full migration inserted at the marker and after installation without it. Run the installed file as one transaction only. Temporary Auth inserts can advance sequences. Fixtures have simulated JWT claims and real PostgreSQL HMAC computations. Assertions cover ACLs, anonymous and expired claims, revoked and expired sessions, subject/session mismatch, missing and stale proof, expired or reused challenge, bad MAC, substituted target, operator-only bootstrap, second bootstrap denial, unapproved and same-session linking, approved linking, isolated inventory, cross-account denial, self-revocation denial, revocation with an outstanding challenge, immutable ownership, audit events and pending-recovery rejection. Both executions passed.

The [browser regression](../blid-test/phase1c_test.py) runs two isolated mobile Chromium profiles with intercepted network calls, verifies nine Web Crypto signatures independently and checks persistence across sign-out. Anonymous and malformed JWT requests to the live device endpoint returned 401 with codes 42501 and PGRST301 respectively. The security advisor comparison found no new category specific to these functions. Four pre-existing categories remain. Physical sign-in, independent operator approval and the two-device signed acceptance sequence are pending.
