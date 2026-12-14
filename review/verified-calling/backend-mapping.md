# Verified calling backend mapping — review only
Observed TEST schema metadata, 2026-12-14. No row data inspected.
- Organization: public.entity_profiles.id, verification_status, verification_expires_at. Confirm status vocabulary and revocation writers before mapping.
- Endpoint: public.entity_endpoints.id, entity_id, verification_status, verification_expires_at, revoked_at.
- Membership: public.entity_authorized_users.entity_id, user_id, member_role, member_status. Membership alone MUST NOT confer ORG_CALL. No endpoint-specific scope or expiry column observed.
- Signing key: public.messaging_device_signing_keys.device_id, user_id, signing_public_key_jwk, verified_at, revoked_at. Key possession alone MUST NOT establish current trusted-device status. Resolve canonical device trust and session binding first.
- Isolated BLID device_keys uses symmetric proof; do not export secrets or reinterpret as P-256 signing keys.
- Call context: authoritative call ID, recipient and device binding must be resolved from existing call lifecycle before implementation; call_invitations was not returned by this metadata query.
- Require dedicated endpoint-scoped, expiring, revocable calling authority, after checking existing equivalent tables across branches.
- Require server-issued challenge tied to session, call, device, and authority; database-time expiry and unique consumption.
- All authorization reads, relevant revocation writers and acceptance must serialize under a documented lock protocol. No independent REST read/write sequence.
- Missing, ambiguous, expired or revoked evidence denies authentication. Do not default absent expiry to infinity.
- No production deployment. No AUTHENTICATED badge until adapter, tests and revocation enforcement are complete.
