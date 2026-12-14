# BLID V2 · TEST integration handoff

**Scope** — Supabase TEST `fsdusofbpwdrdvgexxyw`, branch `test/blid-core-v1-isolated`. Only synthetic identities are in scope. No legal-person verification or production acceptance is implied.

## Physical Android acceptance

The tester reported completion on **14 December 2026 at 13:27 IST (07:57 UTC)** on a physical Android device. The guided runner was delivered in [d1aeab5](https://github.com/oreadsachin400-dev/bharathlink-demo/commit/d1aeab57a178878d4eafc1646165133d95d9af9a). The tester reported the final screen as “Complete · All signed checks passed.” This is first-hand tester evidence recorded from their report. No screenshot, JWT, password or raw device log was collected.

| Guided check | Tester result |
|---|---|
| A received its expected synthetic mapping in the profile | Pass |
| B received its separate expected synthetic mapping in the profile | Pass |
| Both explicit foreign-account selections were rejected | Pass |
| Replaying A after local-scope server logout and before expiry failed to disclose a BLID, while B remained mapped | Pass |
| B signed out successfully | Pass |
| B’s original JWT received an explicit expiration rejection after its natural lifetime | Pass |

The last check used an already signed-out token and required an explicit expiration error. It does not measure an independently configured Auth session timeout. No physical rerun was requested for the later contrast patch.

## Independent database checks

Both confirmed Auth subjects matched the expected distinct synthetic identity records. TEST contained two identity rows and two account links. A and B each had zero remaining Auth sessions and zero unrevoked refresh tokens. Their last sign-ins were 06:30:38 and 06:32:12 UTC respectively. These observations support the final signed-out state. They do not independently reconstruct the six HTTP responses.

V2 remained executable for authenticated users and denied to anon. V1 remained denied to authenticated clients. The [installed migration](../supabase/sql/blid_profile_v2_test.sql) is recorded as 20261214054544. Do not reapply it. The public invoker calls a private fixed-projection definer. Preserve the private schema restrictions, live session checks, and RLS. The earlier advisor comparison found no new categories, with pre-existing warnings still open.

## Operating the TEST build

Use [the TEST runbook](../blid-test/README.md). Serve only the isolated build. The repository root page points to production. The guided route is /check. The scoped contrast patch measured at least 9.02:1 on the sign-in screen in both simulated color schemes and 11.32:1 on completion in Chromium. These measurements are automated browser results.

Treat the two synthetic mappings as persistent fixtures. Do not re-register or transfer them. Mobile numbers, devices, SIMs and emails are replaceable bindings. OTP demonstrates number control only. The target of one BLID per person requires independent authorized identity proof and duplicate-person prevention. Neither a recycled number nor a new SIM confers the previous owner's BLID.
