# P0-B disposable PostgreSQL authorization lab

Base 2b3ed0c1380c2094353de34adeb1bd366a5e3e22. No hosted migration or release switch. The browser gateway stays null. Only the isolated VM adapts the original P0-A backend to this service. The P0-A standalone suite was not rerun.

## Reproduce

Use an unprivileged user on a dedicated Linux development machine with Node 24 and PostgreSQL 17 binaries. In this directory run

```sh
npm ci --ignore-scripts --no-audit --no-fund
PGBIN=/path/to/postgresql/bin ./run.sh
```

The harness creates a new cluster with TCP disabled and a private Unix socket. The local trust method assumes an isolated OS user. The wrapper stops PostgreSQL and removes only its fresh temporary directory on exit. Never point the SQL file at an existing cluster. The bootstrap includes cluster roles and database privilege restrictions. Synthetic fixture provisioning uses the cluster administrator. Authorization traffic uses separate unprivileged connections.

[Captured results](results.txt) cover 87 passing assertions on PostgreSQL 17.5 and Node 24.22.3. This includes both positive and negative checks. No production or hosted data, credentials or keys were used.

## Authority and trust boundaries

- The lab seeds synthetic first roots, session bearer hashes, pending device keys and membership records. Only a trusted device proving both keys can approve an independently provisioned pending device of the same account with exact pinned keys. No legacy promotion or registration RPC. Revoked keys remain recorded. The lab does not supply a real first-root ceremony, recovery workflow or identity provider.
- [continuity.mjs](continuity.mjs) is byte-identical to security/e2ee-continuity/bootstrap-crypto.mjs from 38382f7290a0496198cadbf3ef9c4aaedf584fad. The verifier uses its validated public points, ECDH/HKDF, fingerprints and signature decoding. The lab-specific transcript binds the session, account, device, challenge, expiry, request hashes, pinned keys and server ephemeral point. A device opens an AES-GCM sealed random secret and signs the transcript and secret with a separate ECDSA key. Client private keys stay in the synthetic client. PostgreSQL stores public keys only.
- The trusted verifier is the cryptographic enforcement boundary. Its database login can issue and finish challenges. It must never be distributed to clients. PostgreSQL independently revalidates the bearer, expiry, account hold, device ownership, status, challenge digest and requested audience. A compromised verifier with a bearer is outside this model. Proof verification and fixtures share a process in the harness. The disposable verifier uses volatile pending state and consumes a proof attempt even on failure. Successful challenge spends and message uniqueness persist in PostgreSQL across connections. Process restart and crash recovery were not tested.
- Both logins lack vault access. Nine tables force RLS with only an internal owner policy. The two RPCs have an empty search path and a non-login owner. An additional transactional probe under the client role with temporary SELECT privileges saw zero device rows. That probe rolled back. No external roles were touched.
- A single guard row serializes authority mutations with issue and finish operations at READ COMMITTED. Statement triggers advance the roster generation. This deliberately conservative lab design invalidates unrelated snapshots and limits throughput. The guard and sender/client unique constraint protect writes. The fixture observed actual waits with pg_blocking_pids before releasing each competing transaction. Exactly one duplicate committed. Device revocation and membership changes each invalidated a stale send.
- Per-device envelopes and membership incarnations control retrieval, including the encrypted attachment. Historical membership changes never rewrite old ciphertext. Edits, structured replies, forwarding and protected sends stay closed. The server cannot detect manual redistribution by an authorized reader inside opaque ciphertext. The demonstration stores one synthetic encrypted blob per message. It does not authorize external storage, paginate real inboxes or revoke offline copies.

## Before any broader testing

Keep the browser hold. Independently review the transcript, authenticated directory provenance, root and session provisioning, verifier isolation, rate limits, key custody, challenge cleanup, durable membership administration and transaction scaling. Verify a separate disposable integration against the actual messaging schema and object policies before considering a hosted proposal. Existing legacy APIs and access rules have not been changed. No forward secrecy, backup, physical-device or complete E2EE claim follows from these results.
