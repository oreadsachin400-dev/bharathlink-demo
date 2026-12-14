-- TEST only. Always execute the entire file together.
begin;
-- Apply only to fsdusofbpwdrdvgexxyw after the private gateway fixtures.
-- No schema USAGE, table access or v1 grants for clients.
create function blid_core_v1_test.read_my_profile_v2()
returns jsonb language plpgsql stable security definer set search_path = ''
as $$
declare
  claims jsonb := auth.jwt();
  unavailable constant jsonb := jsonb_build_object('environment','TEST',
    'identity_verified',false,'status','NOT_AVAILABLE','blid',null);
  result jsonb;
begin
  if claims->>'iss' is distinct from 'https://fsdusofbpwdrdvgexxyw.supabase.co/auth/v1'
    or claims->>'aud' is distinct from 'authenticated'
    or claims->>'role' is distinct from 'authenticated'
    or claims->'is_anonymous' is distinct from 'false'::jsonb
    or jsonb_typeof(claims->'exp') is distinct from 'number'
    or (claims->>'exp')::numeric <= extract(epoch from statement_timestamp())
    or claims->>'sub' is distinct from auth.uid()::text
    or not exists (
      select 1 from auth.sessions s join auth.users u on u.id=s.user_id
      where s.id=(claims->>'session_id')::uuid and s.user_id=auth.uid()
        and s.oauth_client_id is null
        and u.is_anonymous is false and u.deleted_at is null
        and (u.banned_until is null or u.banned_until<=statement_timestamp())
        and (s.not_after is null or s.not_after>statement_timestamp())
        and exists (select 1 from auth.refresh_tokens t
                    where t.session_id=s.id and t.revoked is false)
    ) then return unavailable;
  end if;
  result := blid_core_v1_test.profile_gateway_candidate();
  if result->>'status'='SYNTHETIC_TEST_ONLY'
    and result->>'environment'='TEST' and result->'identity_verified'='false'::jsonb
    and exists (select 1 from blid_core_v1_test.identities i
      join blid_core_v1_test.account_links l using(blid)
      where l.account_id=auth.uid() and i.blid=(result->>'blid')::uuid
        and i.synthetic_subject is not null) then
    return jsonb_build_object('environment','TEST','identity_verified',false,
      'status','SYNTHETIC_TEST_ONLY','blid',result->>'blid');
  end if;
  return unavailable;
exception when invalid_text_representation or numeric_value_out_of_range then
  return unavailable;
end;
$$;
revoke all on function blid_core_v1_test.read_my_profile_v2() from public,anon,authenticated,service_role;
-- SQL-standard body binds the helper at creation. No client USAGE on private schema.
grant execute on function blid_core_v1_test.read_my_profile_v2() to authenticated;
create role blid_v2_api_owner nologin noinherit;
grant blid_v2_api_owner to postgres;
grant create on schema public to blid_v2_api_owner;
create function public.blid_test_profile_v2()
returns jsonb language sql stable security invoker set search_path = ''
return blid_core_v1_test.read_my_profile_v2();
revoke all on function public.blid_test_profile_v2() from public,anon,authenticated,service_role;
grant execute on function public.blid_test_profile_v2() to authenticated;
alter function public.blid_test_profile_v2() owner to blid_v2_api_owner;
revoke create on schema public from blid_v2_api_owner;
revoke blid_v2_api_owner from postgres;
notify pgrst, 'reload schema';

do $$
declare
  a uuid:=gen_random_uuid(); b uuid:=gen_random_uuid();
  sa uuid:=gen_random_uuid(); sb uuid:=gen_random_uuid();
  expired uuid:=gen_random_uuid(); revoked uuid:=gen_random_uuid();
  v uuid:=gen_random_uuid(); claims jsonb; patch jsonb;
begin
  if has_function_privilege('anon','public.blid_test_profile_v2()','execute')
    or has_function_privilege('authenticated','public.blid_test_profile_v1()','execute')
    or has_function_privilege('service_role','public.blid_test_profile_v2()','execute')
    or has_schema_privilege('authenticated','blid_core_v1_test','usage')
    or has_schema_privilege('anon','blid_core_v1_test','usage')
    then raise exception 'ACL leak'; end if;
  insert into auth.users(id,is_anonymous) values(a,false),(b,false);
  insert into auth.sessions(id,user_id,not_after) values(sa,a,null),(sb,b,null),
    (expired,a,now()-interval '1 minute'),(revoked,a,null);
  insert into auth.refresh_tokens(session_id,user_id,token,revoked)
    values(sa,a::text,gen_random_uuid()::text,false),(sb,b::text,gen_random_uuid()::text,false),
    (expired,a::text,gen_random_uuid()::text,false),(revoked,a::text,gen_random_uuid()::text,true);
  insert into blid_core_v1_test.identities(blid,synthetic_subject) values(v,gen_random_uuid());
  insert into blid_core_v1_test.account_links(account_id,blid) values(a,v);
  claims:=jsonb_build_object('role','authenticated','aud','authenticated','sub',a,
    'session_id',sa,'is_anonymous',false,'exp',extract(epoch from now())+600,
    'iss','https://fsdusofbpwdrdvgexxyw.supabase.co/auth/v1');
  set local role authenticated;
  perform set_config('request.jwt.claims',claims::text,true);
  if public.blid_test_profile_v2() is distinct from jsonb_build_object(
    'environment','TEST','status','SYNTHETIC_TEST_ONLY','identity_verified',false,'blid',v)
    then raise exception 'own mapping failed'; end if;
  if has_schema_privilege(current_user,'blid_core_v1_test','usage') then raise exception 'direct access'; end if;
  for patch in select value from jsonb_array_elements(jsonb_build_array(
    jsonb_build_object('session_id',expired),jsonb_build_object('session_id',revoked),
    jsonb_build_object('session_id',gen_random_uuid()),
    jsonb_build_object('sub',b),jsonb_build_object('session_id',sb),
    jsonb_build_object('sub',b,'session_id',sb),
    '{"role":"anon"}'::jsonb,'{"is_anonymous":true}'::jsonb,
    '{"is_anonymous":null}'::jsonb,'{"session_id":"bad"}'::jsonb,
    '{"exp":1}'::jsonb,'{"exp":null}'::jsonb,'{"iss":"wrong"}'::jsonb,
    '{"aud":"wrong"}'::jsonb,'{"sub":"bad"}'::jsonb))
  loop
    perform set_config('request.jwt.claims',(claims||patch)::text,true);
    if public.blid_test_profile_v2()->>'status' is distinct from 'NOT_AVAILABLE'
      then raise exception 'invalid claims accepted'; end if;
  end loop;
  reset role;
end $$;
select 'PASS' as blid_security;
rollback;
