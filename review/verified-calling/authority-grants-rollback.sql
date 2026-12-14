-- REVIEW ONLY: isolated authority data model; not a migration.
-- No issuance endpoint or client access. Existing membership never grants calling.
begin;
create schema bl_org_call_authority_review;
revoke all on schema bl_org_call_authority_review from public,anon,authenticated,service_role;
create table bl_org_call_authority_review.grants(
 id uuid primary key,
 organization_id uuid not null references public.entity_profiles(id),
 endpoint_id uuid not null references public.entity_endpoints(id),
 user_id uuid not null references auth.users(id),
 issued_by uuid not null references auth.users(id),
 issued_at timestamptz not null,
 expires_at timestamptz not null,
 revoked_at timestamptz,
 check(expires_at>issued_at),
 check(revoked_at is null or revoked_at>=issued_at)
);
alter table bl_org_call_authority_review.grants enable row level security;
revoke all on bl_org_call_authority_review.grants from public,anon,authenticated,service_role;
-- Grant issuance must independently verify issuer delegation, membership,
-- endpoint ownership and organization status; no issuance function provided.
-- Revocation and call acceptance must lock the same authority row.
-- Never delete or reactivate revoked grants; issue a new grant after review.
-- No production adapter is authorized by this fixture.
select has_table_privilege('authenticated','bl_org_call_authority_review.grants','INSERT')=false as client_insert_blocked,
has_table_privilege('anon','bl_org_call_authority_review.grants','SELECT')=false as anonymous_read_blocked,
has_table_privilege('service_role','bl_org_call_authority_review.grants','UPDATE')=false as service_direct_update_blocked;
rollback;
