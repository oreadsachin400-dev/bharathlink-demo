# Cloudflare original Demo migration — offline review, 12 Dec 2026

**SECURITY HOLD — NOT RELEASE AUTHORIZED.**

- Original main commit: 55bca45ebff8ef8b7f9fbae903af44a647d3ba7e.
- Exact hosting review script Git blob 6aa07cec894bc92a0c32c64d3e9e66959754abe8 reproduced locally; Node self-test 7/7 PASS.
- Private 24 Oct archive SHA-256 and ZIP CRC verified; index SHA-256 matches previous recorded evidence. Archive not uploaded.
- Original source RPC name coverage: DEMO 110/110; official TEST 41/110. Name/EXECUTE presence does not prove signatures, permissions, RLS or runtime.
- Existing private archived recovery review tests rerun locally: 18/18 PASS. It guarded only the old TEST hostname, so would not protect a new Cloudflare hostname.
- Local review-only archive copy hardened to exact origin/backend pairs; unknown origins, including new Cloudflare hosts, blocked before session restoration. Expanded offline suite: 22/22 PASS. This private copy is not included here or deployed.
- Original main HTML and archived TEST HTML differ; native session bridge is present in archive but not main. Do not substitute one for the other.
- Main HTML uses IndexedDB, local/session storage and service worker. A new HTTPS origin does not inherit these stores. New device enrollment and recovery cannot be presumed safe.
- No authenticated login, message decryption, call, push notification, mail or Android migration tests performed.

## Release prerequisites
1. Prefer restoration of original hostname for continuity; verify provider restoration and exact artifact.
2. If Cloudflare required, pin correct environment and source; audit exact new origin, auth redirects, CSP, RPC signatures, authorization, CORS, push registration and native bridge.
3. Preserve old app/browser data. Verify independently approved device/backup recovery without key reset or transfer of unverified trust.
4. Prepare a minimal allowlisted static asset directory (never deploy repository root or private archives). Obtain explicit release approval and perform two-phone tests.
5. Keep the TEST identity core isolated. Do not swap DEMO/TEST URLs or merge missing APIs indiscriminately.

No original app source, database records, account credentials, device keys or live deployment modified. Cloudflare access is user-controlled; this review is not a deploy.
