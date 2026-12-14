# SIM security handoff · 14 December 2026

Only fsdusofbpwdrdvgexxyw on test/blid-core-v1-isolated. Baseline 3a40620377b85e7c487347e30d54d5cb8d350e51. Applied migration 20261214092340 from supabase/sql/blid_sim_phase1d_test.sql. [Platform and regulatory sources](BLID-1D-regulatory-platforms.md).

## Scope and status

TESTED refers to executed synthetic tests within the new gate. All evidence, including VERIFIED, is synthetic. A trusted browser, number control and a SIM observation are separate signals. None proves a unique person. This API issues no identity and transfers no BLID.

| Feature | Status | Boundary |
|---|---|---|
| Registered binding and presence | TESTED | Private staging against current mobile binding, BLID and trusted device. Require fresh matching evidence. |
| Missing, removed or deactivated SIM | TESTED | Operator signals and missing evidence restrict use. No sensor. |
| Replacement, swap, moved device | TESTED | Retire old credential on adverse signal. New proof required. |
| Dual SIM, multiple numbers per BLID | TESTED | Independent mobile bindings and slots. |
| eSIM activation and migration | TESTED | Synthetic profile and migration events only. |
| Portability and international roaming | TESTED | Port requires revalidation. Roaming requires fresh evidence. |
| Loss and recycled numbers | TESTED | Lost credential retired. Independent mobile recovery and new mobile binding required. No inheritance. |
| Completed physical recovery | BLOCKED | Phase 1B remains at 12/15. Hold and deadline unchanged. |
| Unauthorized changes and revocation | TESTED | Trusted session and device proof, terminal credential retirement. |
| Audit and notification queue | IMPLEMENTED | Private events and outbox. External delivery NOT IMPLEMENTED. |
| Concurrent requests and replay | TESTED | Transaction locks, uniqueness, event sequence, single-use challenges. Timing limitation below. |
| Continuous enforcement inside SIM gate | TESTED | Every protected use checks evidence and live authorization. No background presence tracking. |
| Web expiry, revocation and QR relink | TESTED | Synthetic pair only. Six-hour fixed web grant. Separate simulated native policy. |
| Browser acceptance page | TESTED | Automated browser only. Physical Android and iPhone Phase 1D NOT IMPLEMENTED as native apps. |
| Carrier observations, native attestation, real SIM detection and continuous provider updates | BLOCKED | Require native builds, supported devices and authorized provider access. |
| App-wide session enforcement and production integration | NOT IMPLEMENTED | Scope limited to the TEST gate. Legal applicability remains unresolved. |

No independent Phase 1D verification or formal design approval claimed.

## Trust boundary

The authenticated public invoker uses a bound private gateway. The API owner is blid_v2_api_owner. Clients have no private schema usage. All six private tables have RLS with no client policies. Only a trusted fixture operator can stage synthetic credentials, assign channels or submit observations. No persistent channels were provisioned. Never expose these operations as browser switches. Use only random synthetic references. Never submit SIM identifiers, phone numbers or OTPs.

A signed operation binds the session, BLID, device, target and code digest to a 60-second challenge. UNKNOWN, EXPIRED, UNVERIFIED and REVOKED fail closed. VERIFIED lasts at most 120 seconds from observation. A web QR carries a random secret stored as a digest server-side. Confirm within 90 seconds from a different trusted device and session of the same owner. The web grant cannot extend itself. Expiry affects the simulated grant only. Existing Auth sessions and unrelated app routes are unchanged. A future protected operation must run the authorization check server-side in the same transaction. Never trust a cached browser response.

## Physical browser check

1. Open /phase1d in the regular browser profile already trusted for TEST B. Keep TEST A and its recovery tab untouched. Do not clear browser data.
2. Sign in with TEST B on the TEST page and tap **Check access**. Enter no credentials in chat.
3. Expect **PASS** when browser proof succeeds and missing SIM evidence blocks use. A missing or revoked browser key should show **BLOCKED**. Stop on an unexpected result and record only the status and time.
4. Review the examples separately. They are local illustrations. Do not change SIMs. QR pairing needs two independently trusted fixture endpoints with operator-assigned channels and a supported scanner. It is unavailable on the current unassigned accounts.
5. Tap **Sign out of TEST** if signed in. Repeat only on another already trusted profile.

## Execution record

* supabase/review/blid_sim_phase1d_test.sql ran in a rollback transaction before installation with the migration included and again against the installed migration. 95 distinct checks passed on the installed version. JWT claims and operator observations in this suite are fixtures. No physical signed Phase 1D success claimed.
* The separate device gateway rollback suite returned PASS. The Phase 1C browser regression exercised nine HMAC operations with mocked sessions. Existing Android and iPhone Phase 1C acceptance was reported by the founder.
* One overlapping two-connection probe staged one row and rejected a competitor on the same mobile lock with 55P03 SIM_BUSY. Other fixture IDs differed. For an identical tuple run blid_sim_race_a.sql and, during its sleep, blid_sim_race_b.sql on a second TEST connection. Connector retries ran sequentially. Exact simultaneous duplicate contention remains unverified. A checked duplicate staging in one transaction. Both scripts are rollback fixtures.
* Run node blid-test/build.mjs then python blid-test/phase1d_test.py with Playwright Chromium, Pillow and zxing-cpp. The intercepted browser suite passed including QR decoding. Live 360 and 390 pixel layout checks passed. Live anonymous and malformed JWT requests each returned HTTP 401.
* Post-test snapshot matched the original account mappings, device and revocation history, mobile records, approvals, events and pending phase 6 checkpoint. Two device rows including one revoked, six Auth users, zero rows in every SIM table. Recovery fingerprint dbd21792a08b7e9e946f0ce236352f63. Resume 15 December 2026 at 13:58 IST and finish before 17 December 2026 at 13:57 IST. Existing policy digest unchanged. Advisor findings include intentional private RLS tables without policies and pre-existing warnings.
* Before wider use define retention for nonces, events and links, integrate notification delivery, review lock contention and provider assurance, and independently test native clients and signed positive requests.

## Rollback plan · instructions only

Stop fixture writers and remove the preview route. Recheck TEST project identity and disable entry points atomically with the following operator SQL only if rollback is intended.

~~~sql
begin;
revoke execute on function public.blid_test_sim_v1(uuid,text,uuid,text,uuid,text) from authenticated;
revoke execute on function blid_sim_test.gateway(uuid,text,uuid,text,uuid,text) from authenticated;
notify pgrst, 'reload schema';
commit;
~~~

Verify authenticated and anonymous access is denied and compare the original snapshots. Retain private audit history and migration records. Revert only this change on the isolated branch and rebuild the TEST page. Before reactivation invalidate outstanding links and challenges or allow all grants to expire with writers stopped, then rerun rollback tests. Do not drop objects or delete records without separate SQL review.
