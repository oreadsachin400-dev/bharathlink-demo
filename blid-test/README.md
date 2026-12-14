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
