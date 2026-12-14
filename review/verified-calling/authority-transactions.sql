-- REVIEW ONLY. Requires authority-grants-rollback.sql schema/table setup.
-- Private invoker functions; no client grants. Caller session must be validated
-- by a future trusted adapter. Owner provenance must be independently verified.
create function bl_org_call_authority_review.issue(p_id uuid,p_org uuid,p_endpoint uuid,p_target uuid,p_actor uuid,p_expires timestamptz)
returns boolean language plpgsql security invoker set search_path='' as $$
declare t timestamptz; o public.entity_profiles%rowtype; e public.entity_endpoints%rowtype; m public.entity_authorized_users%rowtype; n integer;
begin
 if p_actor is null or p_target is null or p_actor=p_target or p_id is null then return false; end if;
 select * into o from public.entity_profiles where id=p_org for update;
 if not found then return false; end if;
 select * into e from public.entity_endpoints where id=p_endpoint and entity_id=p_org for update;
 if not found then return false; end if;
 perform 1 from public.entity_authorized_users where entity_id=p_org and user_id in(p_actor,p_target) order by user_id for update;
 select * into m from public.entity_authorized_users where entity_id=p_org and user_id=p_actor;
 if not found or m.member_role is distinct from 'owner' or m.member_status is distinct from 'active' then return false; end if;
 if not exists(select 1 from public.entity_authorized_users where entity_id=p_org and user_id=p_target and member_status='active') then return false; end if;
 t:=clock_timestamp();
 if o.verification_status is distinct from 'verified' or e.verification_status is distinct from 'verified' or e.endpoint_type is distinct from 'mobile' or e.revoked_at is not null or o.verification_expires_at is null or e.verification_expires_at is null or p_expires is null or p_expires<=t or p_expires>least(o.verification_expires_at,e.verification_expires_at,t+interval '30 days') then return false; end if;
 insert into bl_org_call_authority_review.grants(id,organization_id,endpoint_id,user_id,issued_by,issued_at,expires_at) values(p_id,p_org,p_endpoint,p_target,p_actor,t,p_expires) on conflict do nothing;
 get diagnostics n=row_count; return n=1;
end $$;
create function bl_org_call_authority_review.revoke(p_id uuid,p_actor uuid)
returns boolean language plpgsql security invoker set search_path='' as $$
declare g bl_org_call_authority_review.grants%rowtype; n integer;
begin
 select * into g from bl_org_call_authority_review.grants where id=p_id;
 if not found or p_actor is null then return false; end if;
 perform 1 from public.entity_profiles where id=g.organization_id for update;
 perform 1 from public.entity_authorized_users where entity_id=g.organization_id and user_id=p_actor and member_role='owner' and member_status='active' for update;
 if not found then return false; end if;
 update bl_org_call_authority_review.grants set revoked_at=clock_timestamp() where id=p_id and revoked_at is null;
 get diagnostics n=row_count; return n=1;
end $$;
revoke all on function bl_org_call_authority_review.issue(uuid,uuid,uuid,uuid,uuid,timestamptz),bl_org_call_authority_review.revoke(uuid,uuid) from public,anon,authenticated,service_role;
-- No deployment: session binding, issuer provenance, duplicate active grants,
-- revocation of all applicable grants, and lock protocol across call acceptance
-- remain mandatory before exposing any adapter.
