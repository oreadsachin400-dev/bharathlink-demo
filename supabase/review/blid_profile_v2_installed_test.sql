-- TEST only. Always execute the entire file together.
begin;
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
