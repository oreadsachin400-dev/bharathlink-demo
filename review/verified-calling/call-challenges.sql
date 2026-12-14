-- REVIEW ONLY. Requires authority fixture setup. No public RPC or badge.
create table bl_org_call_authority_review.call_challenges(
 nonce uuid primary key default gen_random_uuid(),
 call_id uuid not null unique references public.bl20_call_invitations(id),
 session_id uuid not null references auth.sessions(id),
 caller_id uuid not null references auth.users(id),
 recipient_id uuid not null references auth.users(id),
 authority_id uuid not null references bl_org_call_authority_review.grants(id),
 device_id uuid not null references public.messaging_devices(id),
 issued_at timestamptz not null,
 expires_at timestamptz not null,
 consumed_at timestamptz,
 check(caller_id<>recipient_id),
 check(expires_at>issued_at and expires_at<=issued_at+interval '60 seconds'),
 check(consumed_at is null or (consumed_at>=issued_at and consumed_at<expires_at))
);
alter table bl_org_call_authority_review.call_challenges enable row level security;
revoke all on bl_org_call_authority_review.call_challenges from public,anon,authenticated,service_role;
-- Issuer must lock invitation, authority, organization, endpoint, membership,
-- session and canonical device trust; derive all identities from server rows.
-- Signing key alone is not device trust. No issuer until trust mapping approved.
-- Consumption must verify signature against locked context and atomically
-- record acceptance; no client-supplied verification flags.
