-- REVIEW ONLY. Do not deploy before session, rate-limit, trigger and ACL tests.
begin;
create schema if not exists bl_org_registration_review;
revoke all on schema bl_org_registration_review from public, anon, authenticated;
create function bl_org_registration_review.submit_pending(p_name text,p_type text,p_evidence_type text)
returns uuid language plpgsql security definer set search_path='' as $$
declare u uuid := auth.uid(); e uuid;
begin
 if u is null or not exists(select 1 from auth.users a join auth.sessions s on s.user_id=a.id where a.id=u and s.id::text=auth.jwt()->>'session_id' and not a.is_anonymous and a.deleted_at is null and (a.banned_until is null or a.banned_until<=now()) and (s.not_after is null or s.not_after>now())) then raise exception 'Active session required'; end if;
 if p_name is null or char_length(trim(p_name)) not between 2 and 180 then raise exception 'Invalid name'; end if;
 perform pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended(u::text, 0));
 if (select count(*) from public.entity_verification_requests where requester_user_id=u and created_at>=now()-interval '24 hours')>=3 then raise exception 'Daily application limit reached'; end if;
 if exists(select 1 from public.entity_verification_requests where requester_user_id=u and status in ('pending','in_review')) then raise exception 'Existing application pending'; end if;
 insert into public.entity_profiles(entity_type,legal_name,country_code,verification_status,created_by)
 values(p_type,trim(p_name),'IN','pending',u) returning id into e;
 insert into public.entity_verification_requests(entity_id,requester_user_id,evidence_type,status)
 values(e,u,p_evidence_type,'pending');
 -- No membership, verified badge, endpoint or calling permission is granted.
 return e;
end $$;
revoke all on function bl_org_registration_review.submit_pending(text,text,text) from public,anon,authenticated;
grant usage on schema bl_org_registration_review to authenticated;
grant execute on function bl_org_registration_review.submit_pending(text,text,text) to authenticated;
create function public.submit_organization_pending(p_name text,p_type text,p_evidence_type text) returns uuid language sql security invoker set search_path='' as $$ select bl_org_registration_review.submit_pending(p_name,p_type,p_evidence_type) $$;
revoke all on function public.submit_organization_pending(text,text,text) from public,anon,authenticated;
grant execute on function public.submit_organization_pending(text,text,text) to authenticated;
commit;