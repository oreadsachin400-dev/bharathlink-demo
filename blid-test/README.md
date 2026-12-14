# BharathLink BLID profile on TEST

Only use branch `test/blid-core-v1-isolated` and project `fsdusofbpwdrdvgexxyw`. The repository root page still targets production. **Never serve the repository root for these tests.** Use an isolated localhost origin with a clean browser profile. No production deployment or signing secrets are needed.

## Review gate

The staged SQL has not been validated on TEST. Review [the complete rehearsal](../supabase/review/blid_profile_v2_test.sql) before running anything. Its single transaction includes the proposed migration. Run only as a whole on the pre-migration TEST database after explicit review. Do not run selections. On error abort the transaction and discard the connection. The final ROLLBACK undoes the function, grants, synthetic rows and queued notification. Temporary Auth inserts invoke the existing profile trigger. Sequence allocations may survive rollback. The sole DELETE targets the generated session UUID, including its dependent synthetic refresh token. There is no cleanup query against pre-existing accounts.

Only after passing the rehearsal and authorization to persist changes, apply [the standalone migration](../supabase/sql/blid_profile_v2_test.sql) atomically on TEST. It creates a new zero-argument SECURITY DEFINER RPC with an empty search path and static references. It depends on the installed private schema, gateways and Supabase Auth tables, including active refresh tokens. Its owner has elevated read privileges, so keep review focused on its fixed projection and client grants. Never give clients private schema access. Leave v1 on hold. No enrollment, transfer, recovery or verification endpoint is included.

The API requires a Supabase-validated authenticated user JWT from TEST, a matching live session and a non-revoked refresh token. It calls profile_gateway_candidate → profile_gateway → lookup_current_test_blid → lookup_account_blid. It returns only TEST, false verification, status and a synthetic UUID or null. The client cannot select an account. The display expires within 30 seconds or at JWT expiry, whichever comes first. Remote logout requires a fresh request to observe server revocation. Nothing here establishes a legal identity. One permanent BLID per person requires authorized verification and duplicate-person prevention. Phone numbers, SIMs, devices and email are replaceable bindings. OTP shows number control only. A recycled number must never transfer identity.

## Build and checks from the repository root

Use Node 22+ and Python 3 with Playwright and Chromium installed.

```sh
node blid-test/build.mjs
node --test tests/home-profile-isolation.test.mjs
python3 blid-test/mobile.py
```

The build patches the existing app in memory, validates backend and publishable key, and writes only blid-test/dist/index.html. It preserves onboarding, app lock and the existing profile flow. It disables automatic display-name publishing during profile reads and requests server sign-out for the current session. The mobile test uses intercepted HTTP and unsigned fixtures. It does not establish database security.

After installation and authorized synthetic provisioning, run `python3 blid-test/live.py` in a trusted interactive terminal with a mapped TEST account. Use only that account's short-lived access JWT from your own local session, never a refresh token, admin key or chat message. The script checks the expected UUID, anonymous denial, rejection of account parameters, the v1 hold and denial after you sign out. Do not use real personal information. The rehearsal creates no durable account links.

## Physical Android via USB

1. Build as above. On your development computer run `python3 -m http.server 8123 --bind 127.0.0.1 --directory blid-test/dist`.
2. Connect a trusted Android device with USB debugging enabled. Authorize your computer, then run `adb reverse tcp:8123 tcp:8123`. Open http://127.0.0.1:8123/ in a clean Chrome session. Confirm the synthetic TEST banner.
3. Use local demo onboarding with synthetic details and the displayed test code. Skip simulated checks. Go to Home → Open profile → Identity details & test tools. Check my TEST BLID must require sign-in.
4. Choose Phase 1B test login. Sign in with a pre-authorized TEST email account. Tap Check my TEST BLID. Before installation expect unavailable. After installation an unlinked session must show no mapping. A linked fixture must show only its expected synthetic UUID, never a verified badge.
5. Background Chrome and return. Verify the UUID cleared. Recheck, sign out, require server confirmation, then try a different fixture. Never accept the previous account's UUID. Test the old JWT with the live script.
6. Close the session, stop the server, run `adb reverse --remove tcp:8123` and disable USB debugging.
