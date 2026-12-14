# BharathLink BLID profile on TEST

Only use branch `test/blid-core-v1-isolated` and project `fsdusofbpwdrdvgexxyw`. The repository root page still targets production. **Never serve the repository root for these tests.** Use an isolated localhost origin with a clean browser profile. No production deployment or signing secrets are needed.

## Installed TEST migration

Version `20261214054544` is installed on TEST. Do not reapply it. The [pre-install rehearsal](../supabase/review/blid_profile_v2_test.sql) includes the [exact migration](../supabase/sql/blid_profile_v2_test.sql). On the installed project use only the [post-install test](../supabase/review/blid_profile_v2_installed_test.sql) as one transaction ending in ROLLBACK. Synthetic Auth inserts trigger profile creation. Sequences may advance. Neither test creates lasting accounts.

The zero-argument public RPC runs as SECURITY INVOKER under a NOLOGIN owner without schema creation rights. Its SQL-standard body binds a private helper at creation. Authenticated callers have EXECUTE on both functions but no private schema USAGE. The private SECURITY DEFINER helper retains postgres ownership because the existing deny-by-default private tables have no read policies. It has an empty search path, accepts no parameters and performs only static reads. V1 stays on hold. Neither anon nor service_role has EXECUTE on V2. No existing RLS policies were changed.

The API requires a Supabase-validated authenticated user JWT from TEST, a matching live session and a non-revoked refresh token. It calls profile_gateway_candidate → profile_gateway → lookup_current_test_blid → lookup_account_blid. It returns only TEST, false verification, status and a synthetic UUID or null. The client cannot select an account. The display expires within 30 seconds or at JWT expiry, whichever comes first. Remote logout requires a fresh request to observe server revocation. Nothing here establishes a legal identity. One permanent BLID per person requires authorized verification and duplicate-person prevention. Phone numbers, SIMs, devices and email are replaceable bindings. OTP shows number control only. A recycled number must never transfer identity.

## Build and checks from the repository root

Use Node 22+ and Python 3 with Playwright and Chromium installed.

```sh
node blid-test/build.mjs
node --test tests/home-profile-isolation.test.mjs
python3 blid-test/mobile.py
```

The build patches the existing app in memory, validates backend and publishable key, and writes only blid-test/dist/index.html. It preserves onboarding, app lock and the existing profile flow. It disables automatic display-name publishing during profile reads and requests server sign-out for the current session. The mobile test uses intercepted HTTP and unsigned fixtures. It does not establish database security.

Run `python3 blid-test/serve.py` only on the owner-only cloud preview port 3000. Run `python3 blid-test/smoke.py` in a second terminal to check mobile startup, TEST health and live 401 responses. Use a Chromium trust store configured for the environment. Keep certificate checks enabled.

Create two dedicated confirmed synthetic users in the TEST Auth dashboard using controlled test mailboxes. Have an authorized TEST administrator associate two distinct synthetic fixtures by Auth UUID. Never use real identities. With both accounts signed in on separate browser profiles, run `python3 blid-test/live.py` in a trusted interactive terminal. Use each short-lived access JWT only at the hidden prompt, never in chat, logs or shell arguments. Compare against independently known fixture BLIDs. The runner tests both directions, asks you to sign out A, checks B remains active and waits until B’s original JWT expires plus 65 seconds. It cannot provision users or change their mappings.

## Physical Android via USB

1. Build as above. On your development computer run `python3 -m http.server 8123 --bind 127.0.0.1 --directory blid-test/dist`.
2. Connect a trusted Android device with USB debugging enabled. Authorize your computer, then run `adb reverse tcp:8123 tcp:8123`. Open http://127.0.0.1:8123/ in a clean Chrome session. Confirm the synthetic TEST banner.
3. Use local demo onboarding with synthetic details and the displayed test code. Skip simulated checks. Go to Home → Open profile → Identity details & test tools. Check my TEST BLID must require sign-in.
4. Choose Phase 1B test login. Sign in with a pre-authorized TEST email account. Tap Check my TEST BLID. An unlinked session must show no mapping. A linked fixture must show only its expected synthetic UUID, never a verified badge.
5. Background Chrome and return. Verify the UUID cleared. Recheck, sign out, require server confirmation, then try a different fixture. Never accept the previous account's UUID. Test the old JWT with the live script.
6. Close the session, stop the server, run `adb reverse --remove tcp:8123` and disable USB debugging.

## Guided mobile verification for the mapped synthetic pair

On the private preview open `/check` in Android Chrome. This route does not load a saved app session. Use the dedicated email and password for A, then B in the same tab. Do not send credentials or tokens through chat. Keep Chrome visible during the checks. The page uses the TEST Auth password endpoint and holds the returned access tokens in memory only. Its expected account and mapping fingerprints are specific to this TEST pair. They are test assertions, never authorization inputs.

The checks compare the V2 response with each expected mapping and exercise the existing profile panel. They reject explicit foreign account selectors in both directions, sign out the current A session only, replay A before expiry, verify B again, then sign out B. The original B token is retried after its natural expiration plus 65 seconds. Only an explicit expiration error counts as a pass. This tests JWT expiration separately from the database not_after assertion in the installed SQL fixture. Closing the tab ends the runner. If interrupted before sign-out, the server sessions may still exist. The runner has no remote telemetry. Share only the result labels.

Run `python3 blid-test/guided_test.py` for the offline two-account browser test. This intercepts the network, substitutes synthetic fixture fingerprints and accelerates the expiry wait. It cannot establish live JWT results.

[Physical Android acceptance and TEST handoff](../docs/BLID-TEST-handoff-2026-12-14.md)

[Synthetic mobile binding and recovery](../docs/BLID-mobile-TEST.md)

## Phase 1B physical Android acceptance

Use the owner-only preview route `/phase1b` on Android Chrome. This is independent of the completed V2 session test. On the first visit use the existing dedicated A account followed by B. Keep the tab open until the first 12 checks finish and both sessions sign out. The remaining items wait for the server's real 24-hour hold. Return on the same route with A after the displayed start time and before the 72-hour request expiry. The clock shown is local to the device. Database time alone enforces eligibility. A cancelled or expired request needs operator review. Closing the tab during sign-in may interrupt sign-out.

The installed [single-run script](../supabase/sql/blid_android_phase1b_test.sql), migration 20261214081213, is specific to two preapproved account and BLID fingerprints. The only argument is the expected phase, with -1 for readback. No browser input selects a phone, evidence, account, clock or operation. Existing live session and mobile gates remain in effect. The private invoker factory has no client grants. Fixture numbers and independent proof references are server-generated synthetic UUIDs. Fresh synthetic number evidence is recorded only when the backend hold has elapsed and the normal completion gate has first required it.

Each phase is atomic. A links two numbers, checks replay and last-binding protection. B attempts a duplicate. A unlinks a spare and changes the first number, then retries stale proof. B takes the released number with fresh synthetic evidence and attempts to unlink A’s replacement. A tests missing proof, cancellation and the hold on a new recovery. B attempts foreign cancellation and completion. After the hold, A completes and tests replay. Exact active binding sets and both permanent identity fingerprints are checked at every checkpoint. The run retains synthetic history and one active synthetic number per account. There is no reset button. No real number, OTP, password reset, SIM validation or full account recovery is involved.

[The pre-install rehearsal](../supabase/review/blid_android_phase1b_test.sql) requires inlining the migration at the marker before execution in one transaction on a pre-install TEST database. Do not run it on the installed project. Its temporary identities run only through the enforced hold and are rolled back. The UI test `python3 blid-test/phase1b_test.py` intercepts all traffic. No physical acceptance is inferred from either test. The runner records server checkpoints only. Share result labels without passwords, session credentials or screenshots of login fields.

### Phase 1B sign-in troubleshooting

On 14 December 2026 at 08:18:44 UTC the second password sign-in returned HTTP 400 `invalid_credentials`. The first login and checkpoint read returned 200, and local-scope sign-out returned 204. The second account never reached the checkpoint RPC. Phase 0 remained intact. The error cannot identify which credential was incorrect.

The updated screen rejects reuse of A’s email before submitting B. For an invalid credential response, it clears the password and allows manual correction in the same tab. A stays in memory during the original three-minute window, which retries cannot extend. Keep Chrome visible. Use **Sign out A and stop** to exit early. If the window ends, sign in as A again. This UI timeout does not change JWT lifetime or the recovery hold. No credentials should be shared in chat.

[Phase 1C device trust, operator procedure and Android instructions](../docs/BLID-device-TEST.md)

[Phase 1D SIM gate and browser acceptance](../docs/BLID-1D-TEST.md)
