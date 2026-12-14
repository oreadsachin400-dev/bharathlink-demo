-- REVIEW ONLY. No production trust writes or release changes.
create schema bl_bootstrap_review;
revoke all on schema bl_bootstrap_review from public,anon,authenticated,service_role;
create table bl_bootstrap_review.requests (
 id uuid primary key,
 account_id uuid not null references auth.users(id),
 session_id uuid not null references auth.sessions(id),
 device_id uuid not null references public.messaging_devices(id),
 continuity_id uuid not null unique references bl_legacy_continuity_v2.challenges(id),
 blid uuid not null,
 signing_key_digest text not null check(signing_key_digest ~ '^[a-f0-9]{64}$'),
 issued_at timestamptz not null,
 expires_at timestamptz not null,
 check(expires_at>issued_at and expires_at<=issued_at+interval '5 minutes')
);
alter table bl_bootstrap_review.requests enable row level security;
revoke all on bl_bootstrap_review.requests from public,anon,authenticated,service_role;
-- No independent real identity provider or canonical BLID/device mapping yet.
-- Do not treat synthetic approvals or continuity proof as account ownership.
create function bl_bootstrap_review.approve(p_request uuid)
returns boolean language sql security invoker set search_path='' as $$ select false $$;
revoke all on function bl_bootstrap_review.approve(uuid) from public,anon,authenticated,service_role;
