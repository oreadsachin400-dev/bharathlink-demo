# BharathLink Smart Schedule — Product & Engineering Specification

Status: proposed feature specification only. This document does not claim that scheduled messaging is implemented.

## Product goal

Allow a sender to compose a message now and have BharathLink deliver it at a chosen future time, even when the sender's phone is offline at delivery time.

Initial scope:
- One-to-one text messages.
- Group text messages only after group-recipient/device-envelope rules pass review.
- Scheduled list with edit, cancel, and delivery status.
- Device-local time-zone selection, stored as an absolute UTC instant plus the IANA time-zone identifier used when scheduling.
- Background server-side delivery with bounded retries and idempotency.

Later scope:
- Images, videos, documents, voice notes, recurring schedules, business announcements, and reminders.

## Non-negotiable security requirements

1. Preserve end-to-end encryption. The sender's trusted client encrypts the message before it is submitted for scheduling.
2. The scheduler stores only ciphertext, IV/nonce, encryption version, recipient/device envelope data, and minimum routing metadata. It must never receive plaintext, message keys, private keys, or E2EE session secrets.
3. No plaintext fallback. If the client cannot create valid E2EE ciphertext/envelopes for the intended recipients, scheduling must fail closed.
4. Scheduling must not silently register a new device or bypass trusted-device approval. Existing BharathLink device-security hold remains in force.
5. Enforce sender ownership, conversation membership, recipient authorization, and RLS/service-role boundaries. Clients cannot directly mark a message as delivered.
6. Use an idempotency key per scheduled submission and a unique delivery record per scheduled item/recipient/device to prevent duplicate sends.
7. Never expose message contents in push notifications, logs, analytics, error messages, or server-side dashboards.
8. Cancel/edit operations must be authenticated and allowed only while the item is pending. A delivery already claimed by the worker cannot be represented as cancelled.
9. Apply rate limits, maximum scheduling horizon, payload-size limits, retention/cleanup, and audit events that contain metadata only.

## Delivery model

- Client composes and encrypts locally using the existing approved E2EE message pipeline.
- Client submits ciphertext and per-recipient device envelopes plus scheduled_for (UTC), timezone, conversation ID, encryption version, and idempotency key.
- Server validates authorization and persists the opaque encrypted payload in a pending queue.
- A server-side worker claims due rows atomically using a lease/claim token, writes or publishes the existing encrypted message/envelope records, and marks each recipient/device delivery idempotently.
- Retries use exponential backoff and a bounded attempt count. Permanent authorization or envelope errors move to failed with a safe reason code.
- Sender can see pending, sent, failed, and cancelled states. A server acknowledgement means queued/accepted; it must not be presented as recipient-read or recipient-delivered unless the existing receipt protocol confirms that state.

## Recipient-device and group safety

The encrypted envelopes are bound to recipient device identities. If a recipient adds/revokes a device or group membership changes after scheduling, the worker must not invent new envelopes or re-encrypt. The system must either:
- deliver only to still-authorized devices for which valid envelopes were created, with a clearly defined product policy; or
- pause/fail the schedule and ask the sender to reopen the trusted client to refresh recipient envelopes.

For the first release, prefer the safer second policy whenever recipient/device membership has changed. Group scheduling stays disabled until this behavior and group-key rotation are independently verified.

## Suggested state machine

pending -> claimed -> sent
pending -> cancelled
pending -> failed
claimed -> pending (lease expiry/retry)
claimed -> failed (permanent error / retry limit)

Every transition is server-authorized and recorded. A worker crash must not cause duplicate delivery.

## Suggested storage model (not a migration)

A private table such as scheduled_message_jobs should contain:
- id, sender_user_id, conversation_id
- scheduled_for timestamptz, timezone text
- ciphertext bytea/text, nonce_or_iv, encryption_version
- opaque recipient/device envelope payload (or normalized private child rows)
- idempotency_key, state, attempt_count, next_attempt_at
- claimed_at, claim_token, sent_at, cancelled_at, safe_error_code
- created_at, updated_at

Do not expose this table directly to anon/authenticated clients. Use narrowly scoped RPCs/Edge Functions with explicit authorization. The final schema must be reconciled with the existing message_envelopes model before any migration is written.

## User experience

- Chat composer: Schedule icon/action next to Send.
- Date/time picker with device-local display and explicit time-zone confirmation.
- Review screen showing recipient/conversation, scheduled date/time, and encrypted status.
- Scheduled Messages screen grouped by upcoming, sent, failed, and cancelled.
- Edit/cancel available only while pending.
- Delivery status wording must distinguish “Scheduled”, “Sent to server”, “Delivered” (only when receipt-confirmed), and “Failed”.

## Release phases and acceptance criteria

### Phase A — safe one-to-one text pilot
- Existing trusted device only; no device enrollment from the schedule flow.
- Client encryption produces valid ciphertext and all required device envelopes.
- Server cannot read plaintext or keys.
- Worker delivers once despite retries/restarts.
- Cancel/edit race tests prove no post-cancel delivery.
- Sender offline at delivery time does not prevent delivery.
- Recipient can decrypt on an authorized device.
- Revoked/changed recipient device causes safe pause/failure, not plaintext fallback.

### Phase B — groups
- Membership snapshot/change detection.
- Group-key rotation and envelope refresh rules.
- Duplicate prevention across all members/devices.
- Tests for member removal, new member addition, and revoked devices.

### Phase C — media and recurring schedules
- Encrypted attachment storage and expiring upload/download authorization.
- Quotas, storage cleanup, and recurring schedule abuse controls.

## Required automated tests

- Reject plaintext body and missing/invalid ciphertext, IV/nonce, version, or envelope.
- Reject non-member sender and unauthorized recipient.
- Reject direct client writes to queue/worker state.
- Reject duplicate idempotency keys without creating duplicate jobs.
- Correct UTC delivery across daylight-saving/time-zone changes.
- Atomic claim and lease recovery under concurrent workers.
- Retry backoff and terminal failure.
- Cancel/edit before claim; cancel/edit after claim rejected or accurately reported.
- Sender offline at delivery time.
- Recipient key/device revoked or changed after schedule.
- Group membership changed after schedule.
- Logs, notifications, and telemetry contain no plaintext or key material.
- Existing immediate messaging, E2EE, RLS, CSP, and device approval tests remain green.

## Current integration boundary

This is a design specification on an isolated review branch. No UI, database migration, Edge Function, worker, Netlify deployment, production deployment, or live scheduled message has been created by this change. Implementation must wait until the correct TEST source/backend is attested and the existing E2EE device-security hold is resolved.
