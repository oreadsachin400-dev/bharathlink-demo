# BLID profile integration review — 12 Dec 2026
Status: UI REVIEW ONLY — not merged, deployed, or connected to live BLID data.

Original source: main commit 55bca45ebff8ef8b7f9fbae903af44a647d3ba7e, index.html Git blob f69843734709bf1205435efaad1fc7fb3c62daad.
Existing TrustCard and backend profile render use KvRow. Keep all existing rows, styling, verification flags, IDs and API calls unchanged. The two exact replacement anchors below were unique in the pinned source; reversing replacements reproduced the original text exactly.

Pending UI placeholder only: no real BLID issuance or inference from account/mobile/messaging/mail IDs. Do not use a client-provided field to display an authoritative BLID. A trusted authenticated server-side mapping and ownership tests are needed before showing a real BLID. Never expose the privileged synthetic TEST schema to browser roles.

## Anchor 1
Before:
```js
  const rows = [
    KvRow('Mobile number', [Util.formatMobile(s.account.mobile)
```
After:
```js
  const rows = [
    KvRow('Permanent BLID', 'Not issued — identity integration pending'),
    KvRow('Mobile number', [Util.formatMobile(s.account.mobile)
```

## Anchor 2
Before:
```js
          KvRow('Account ID', q.account_id || '—'),
          KvRow('Messaging ID'
```
After:
```js
          KvRow('Account ID', q.account_id || '—'),
          KvRow('Permanent BLID', 'Not issued — identity integration pending'),
          KvRow('Messaging ID'
```

Standalone investor-poc/index.html contains a separate sample profile with synthetic BLIDs and number bindings. Its verification fields stay Not verified. Original source currently includes mobile, Aadhaar, KYC, UPI and verified legal name fields; bank verification is shown as an explicit unverified sample field in the standalone preview only. No claim of bank verification API or existing bank profile field.

No live integration, real identity issuance, browser/Android testing, or release approval. Do not deploy repository root.
