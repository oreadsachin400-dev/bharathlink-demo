-- REVIEW ONLY. No trust activation, no existing device changes.
-- Apply after bootstrap-bridge.sql in isolated rollback TEST.
create table bl_bootstrap_review.device_mapping_candidates (
 id uuid primary key,
 request_id uuid not null unique references bl_bootstrap_review.requests(id),
 blid uuid not null references blid_core_v1_test.identities(blid),
 account_id uuid not null references auth.users(id),
 blid_device_token uuid not null references blid_core_v1_test.identity_devices(device_token),
 e2ee_device_id uuid not null references public.messaging_devices(id),
 signing_key_digest text not null check(signing_key_digest ~ '^[a-f0-9]{64}$'),
 created_at timestamptz not null default clock_timestamp(),
 -- Candidate records cannot confer trust.
 state text not null default 'PENDING' check(state='PENDING')
);
alter table bl_bootstrap_review.device_mapping_candidates enable row level security;
revoke all on bl_bootstrap_review.device_mapping_candidates from public,anon,authenticated,service_role;
-- Check consistency only; not independent ownership or key possession proof.
create function bl_bootstrap_review.mapping_context_matches(p_id uuid)
returns boolean language sql security invoker set search_path='' as $$
select exists(
 select 1 from bl_bootstrap_review.device_mapping_candidates m
 join bl_bootstrap_review.requests r on r.id=m.request_id
 join blid_core_v1_test.account_links a on a.account_id=m.account_id and a.blid=m.blid
 join blid_core_v1_test.identity_devices b on b.device_token=m.blid_device_token and b.blid=m.blid
 join public.messaging_devices d on d.id=m.e2ee_device_id and d.user_id=m.account_id
 join bl_legacy_continuity_v2.challenges c on c.id=r.continuity_id
 where m.id=p_id and r.blid=m.blid and r.account_id=m.account_id
 and r.device_id=m.e2ee_device_id and r.signing_key_digest=m.signing_key_digest
 and c.user_id=r.account_id and c.session_id=r.session_id and c.device_id=r.device_id
 and c.state='PROVEN' and r.expires_at>clock_timestamp()
 and b.revoked_at is null and d.revoked_at is null
)
$$;
revoke all on function bl_bootstrap_review.mapping_context_matches(uuid) from public,anon,authenticated,service_role;
-- No activation function: real independent evidence, canonical transcript key digest,
-- live session and shared revocation locks must be implemented and tested first.
