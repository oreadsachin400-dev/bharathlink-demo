-- TEST only. No BLID issuance or recovery. Applied after synthetic rollback checks.
create schema blid_app_gate_v1;
revoke all on schema blid_app_gate_v1 from public,anon,authenticated,service_role;
create function blid_app_gate_v1.session_valid()
returns boolean language sql stable security definer set search_path='' as $f$
select exists(select 1 from auth.sessions s join auth.users u on u.id=s.user_id
where s.id::text=auth.jwt()->>'session_id' and s.user_id=auth.uid()
and auth.jwt()->>'role'='authenticated'
and (s.not_after is null or s.not_after>now())
and not u.is_anonymous and u.deleted_at is null and (u.banned_until is null or u.banned_until<=now()));
$f$;
revoke all on function blid_app_gate_v1.session_valid() from public,anon,authenticated,service_role;
grant usage on schema blid_app_gate_v1 to authenticated;
grant execute on function blid_app_gate_v1.session_valid() to authenticated;
create function public.get_my_blid_status_v1()
returns jsonb language plpgsql stable security invoker set search_path='' as $f$
begin
 if not blid_app_gate_v1.session_valid() then raise exception 'SESSION_REQUIRED'; end if;
 if not exists(select 1 from public.profiles p where p.user_id=auth.uid()) then raise exception 'PROFILE_REQUIRED'; end if;
 return jsonb_build_object('schema_version',1,'environment','TEST','blid',null,'identity_state','NOT_ISSUED','person_verified',false,'dedupe_state','UNKNOWN','recovery_state','NOT_AVAILABLE','reason','AUTHORISED_IDENTITY_PROVIDER_PENDING');
end $f$;
revoke all on function public.get_my_blid_status_v1() from public,anon,authenticated,service_role;
grant execute on function public.get_my_blid_status_v1() to authenticated;
comment on function public.get_my_blid_status_v1() is 'TEST read-only status. No identity issuance, provider evidence, account recovery, or existing identity migration.';
