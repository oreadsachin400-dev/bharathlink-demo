# P0 messaging hold and offline verification

Base commit 8419a9cb61776dd048142f2909a9c6fd118fece4. The parent report and characterization script describe the original blob. Run `node security-review/e2ee-20261215/p0/test.mjs` from a Git checkout containing that blob with Node 24.22.3. The run completed 67 assertions. No service, browser account, database or installed application is needed.

## Operational impact

The review browser explicitly binds a null gateway. Encrypted messaging activation, reads, sends and new uploads stop before contacting a messaging service. No runtime release flag exists. Diagnostic enrollment and its key deletion UI have been removed. Edit, reply, forward and protected consume remain held even in the isolated client. The shared auth cache and refresh check a session generation. The direct refresh path uses the same reader as history. Existing stored data was never opened by this review. Do not deploy this branch as a working chat release.

The existing-key readiness helper comes from 8c790aa. The unmodified device-holder adapter from 38382f7 is used offline to assert that the consent path stays closed. Its proof of possession cannot approve a device. No trusted signer bootstrap or legacy promotion has been wired into the app. The local ECDH consistency probe uses disposable material only. It does not establish remote trust.

## What the tests establish

- Synthetic non-exportable P-256 keys, real AES-GCM/HKDF, in-memory session bindings and mock uploads. The harness binds the offline server only in a separate VM. It checks the shipped null binding separately.
- User, session generation, device, public and private key consistency, revocation and role of explicit trust. Account switch cancels the earlier activation. No automatic key replacement.
- Immutable server history with sender/client uniqueness, exact recipient sets, device pins and membership generations. The client checks scope and page duplicates. The server rechecks the page before plaintext returns. Repeated legitimate history reads remain available. Two concurrent calls with one ID resulted in one accepted write in one process.
- Fresh upload tickets bind media to a session, device, conversation, roster version, IV and key digest. Edits and automatic history sharing are held. Membership changes restrict future reads. This cannot erase copies already decrypted or prevent a human recipient from manually sharing content.
- Direct and group round trips, ciphertext corruption of uploaded files, inline document and voice metadata, bidirectional legacy message and direct photo descriptor compatibility. No physical recording, playback, IndexedDB migration or live object retrieval was exercised.

## Gates before integration

1. No authoritative hosted trust or revocation API was verified. The offline server assumes preverified session proof supplied by trusted fixture state. Require independently approved enrollment, live device possession, expiry, terminal revocation, recovery checks and authenticated public-key history. Exclude unapproved, revoked and replacement keys. Never accept client assertions as proof.
2. The fixture roster and manifest share a source. Obtain independent authenticated membership and device evidence with monotonic versions, anti-rollback and key transparency before trusting a live directory.
3. Replace single-process state with transactional membership locking, immutable audience snapshots, unique sender/client IDs and durable replay enforcement. Restrict direct table access and legacy RPCs, including enrollment, edits and storage, and verify effective ACLs and RLS in an approved disposable database. No hosted access control was changed. Other deployed clients retain their original behavior.
4. Keep edits, quotations, forwarding, view-once and expiry paths held pending authenticated revisions, original audience enforcement, storage ownership and one-use authorization. Test session transitions in UI caches, browser tabs, storage and network retries. The offline service does not implement protected delivery or persistence.
5. Forward secrecy, encrypted backup and independent protocol review are outstanding. A successful fixture run does not authorize release.
