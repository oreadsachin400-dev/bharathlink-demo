# Original DEMO restoration gate — 12 December 2026

**REVIEW ONLY — NO DEPLOYMENT APPROVAL. Issue #25 remains OPEN.**

Exact recovered private October archive SHA256:
44d59dab7308b5709b76d92faee3dd28282476f97932fd1de49a66f2fd4bdd9e
Archived index.html SHA256:
b52b038df250d10e3553850d89b81b73af1d6a2087a1c027918e789b25e7182f

Current-turn local checks: ZIP CRC passed; all 4 manifest file hashes matched; Node --check on the single inline JavaScript block passed. No claim of authenticated runtime or security audit.
Archived root HTML targets original DEMO backend; its archived app.js points to a third project, is not referenced by the root HTML, and must not be included blindly. The native bridge checks the exact old Netlify origin. New Cloudflare origin will not inherit old browser storage or native trust.

Read-only current-turn static function-name / authenticated EXECUTE comparison, using literal rpc/callRpc/rpcCall calls plus literal /rest/v1/rpc/ paths (not a complete dynamic API inventory):
- Archive: 122 candidate names, DEMO 120 present/120 executable; official 20-TEST 44 present/44 executable.
- DEMO missing get_my_messaging_device_enrollment_status and request_messaging_device_enrollment. These are referenced by the archived enrollment flow. Do not bypass or substitute legacy registration.
- Pinned GitHub main 55bca45ebff8ef8b7f9fbae903af44a647d3ba7e, blob f69843734709bf1205435efaad1fc7fb3c62daad: 120 static candidate names, DEMO 120 present/120 executable. Main lacks BLNativeSession and archived enrollment reference; it is not an equivalent replacement.
- Counts use a broader extraction than earlier 110-name audits. RPC name and EXECUTE presence do not establish signature/RLS/cryptographic/runtime compatibility.

Decision: original DEMO is the compatibility candidate for a separately identified browser restoration, not a TEST backend swap. First reconcile device enrollment and authenticated session/key continuity, confirm call signaling/TURN and mail contracts, and obtain release review. Then test with two authorized Android phones before considering BLID integration. No actual person BLID issuance without trusted evidence. Do not reset keys, erase device storage, grant test schema API privileges, publish the archive, or deploy repository root. No production data read or changed. The private archive stays private.

The already deployed standalone investor preview remains separate and is not a working communications app.
