-- Run as one rollback-only TEST transaction. All rows belong to fresh synthetic fixtures.
begin;
-- MIGRATION
create function pg_temp.device_call(k jsonb,op text,dest uuid default null)
returns jsonb language plpgsql security invoker set search_path='' as $$
declare d uuid:=(k->>'id')::uuid; c jsonb; mac text;
begin
 c:=public.blid_test_devices_v1('CHALLENGE',d,op,dest,null,null);
 if c->>'status' is distinct from 'CHALLENGE' then return c; end if;
 mac:=encode(extensions.hmac(convert_to(c->>'message','UTF8'),decode(k->>'material','hex'),'sha256'),'hex');
 return public.blid_test_devices_v1('PROVE',d,op,dest,(c->>'nonce')::uuid,mac);
end $$;
do $$
declare
 u uuid:=gen_random_uuid(); w uuid:=gen_random_uuid(); v uuid:=gen_random_uuid(); z uuid:=gen_random_uuid();
 s1 uuid:=gen_random_uuid(); s2 uuid:=gen_random_uuid(); sw uuid:=gen_random_uuid();
 expired uuid:=gen_random_uuid(); revoked uuid:=gen_random_uuid();
 a jsonb; b jsonb; c jsonb; d uuid; e uuid; claims jsonb; second_claims jsonb;
 mac text; n uuid; r jsonb; x jsonb;
begin
 if has_function_privilege('anon','public.blid_test_devices_v1(text,uuid,text,uuid,uuid,text)','execute')
    or has_function_privilege('authenticated','blid_core_v1_test.device_decide(uuid,text,uuid,uuid,uuid)','execute')
    or has_table_privilege('authenticated','blid_core_v1_test.device_keys','select')
    or has_schema_privilege('authenticated','blid_core_v1_test','usage') then raise exception 'ACL'; end if;
 insert into auth.users(id,is_anonymous,email_confirmed_at) values(u,false,now()),(w,false,now());
 insert into auth.sessions(id,user_id,not_after) values(s1,u,null),(s2,u,null),(sw,w,null),
    (expired,u,now()-interval '1 minute'),(revoked,u,null);
 insert into auth.refresh_tokens(session_id,user_id,token,revoked)
    select id,user_id::text,gen_random_uuid()::text,id=revoked from auth.sessions
      where id in(s1,s2,sw,expired,revoked);
 insert into blid_core_v1_test.identities(blid,synthetic_subject) values(v,gen_random_uuid()),(z,gen_random_uuid());
 insert into blid_core_v1_test.account_links(account_id,blid) values(u,v),(w,z);
 claims:=jsonb_build_object('role','authenticated','aud','authenticated','is_anonymous',false,
   'iss','https://fsdusofbpwdrdvgexxyw.supabase.co/auth/v1','exp',extract(epoch from now())+300,
   'sub',u,'session_id',s1);
 second_claims:=claims||jsonb_build_object('session_id',s2);
 set local role authenticated;
 for x in select value from jsonb_array_elements(jsonb_build_array(
   jsonb_build_object('session_id',expired),jsonb_build_object('session_id',revoked),
   jsonb_build_object('session_id',sw),'{"is_anonymous":true}'::jsonb,'{"exp":1}'::jsonb)) loop
   perform set_config('request.jwt.claims',(claims||x)::text,true);
   if public.blid_test_devices_v1('ENROLL',null,null,null,null,null)->>'status' is distinct from 'DENIED'
     then raise exception 'bad session accepted'; end if;
 end loop;
 perform set_config('request.jwt.claims',claims::text,true);
 a:=public.blid_test_devices_v1('ENROLL',null,null,null,null,null);
 d:=(a->>'id')::uuid;
 if d is null or pg_temp.device_call(a,'LIST')->>'status' is distinct from 'DENIED'
   or pg_temp.device_call(a,'BOOTSTRAP')->>'status' is distinct from 'DENIED'
   then raise exception 'untrusted device'; end if;
 reset role;
 if blid_core_v1_test.device_decide(v,'BOOTSTRAP',null,d,null)<>'DENIED' then raise exception 'no proof'; end if;
 set local role authenticated;
 c:=public.blid_test_devices_v1('CHALLENGE',d,'REQUEST',null,null,null);
 n:=(c->>'nonce')::uuid;
 mac:=encode(extensions.hmac(convert_to(c->>'message','UTF8'),decode(a->>'material','hex'),'sha256'),'hex');
 perform set_config('request.jwt.claims',second_claims::text,true);
 if public.blid_test_devices_v1('PROVE',d,'REQUEST',null,n,mac)->>'status' is distinct from 'DENIED'
    then raise exception 'cross session'; end if;
 perform set_config('request.jwt.claims',claims::text,true);
 if public.blid_test_devices_v1('PROVE',d,'REQUEST',null,n,repeat('0',64))->>'status' is distinct from 'DENIED'
   then raise exception 'bad mac'; end if;
 if public.blid_test_devices_v1('PROVE',d,'REQUEST',null,n,mac)->>'status' is distinct from 'DENIED'
   then raise exception 'bad proof replay'; end if;
 if pg_temp.device_call(a,'REQUEST')->>'status' is distinct from 'PENDING' then raise exception 'candidate'; end if;
 reset role;
 -- Age only newly generated transaction fixtures to exercise denial paths.
 update blid_core_v1_test.device_keys set proved_at=now()-interval '6 minutes' where id=d;
 if blid_core_v1_test.device_decide(v,'BOOTSTRAP',null,d,null)<>'DENIED' then raise exception 'stale proof'; end if;
 insert into blid_core_v1_test.device_challenges(actor,sid,op,issued)
    values(d,s1,'REQUEST',now()-interval '2 minutes') returning nonce into n;
 mac:=encode(extensions.hmac(convert_to(concat_ws('|','BLID1C','fsdusofbpwdrdvgexxyw',
   v,u,s1,d,'REQUEST','-',n),'UTF8'),decode(a->>'material','hex'),'sha256'),'hex');
 set local role authenticated;
 if public.blid_test_devices_v1('PROVE',d,'REQUEST',null,n,mac)->>'status' is distinct from 'DENIED'
    then raise exception 'expired challenge'; end if;
 if pg_temp.device_call(a,'REQUEST')->>'status' is distinct from 'PENDING' then raise exception 'renew'; end if;
 reset role;
 if blid_core_v1_test.device_decide(z,'BOOTSTRAP',null,d,null)<>'DENIED' then raise exception 'owner'; end if;
 if blid_core_v1_test.device_decide(v,'BOOTSTRAP',null,d,null)<>'DEVICE_REGISTERED' then raise exception 'bootstrap'; end if;
 set local role authenticated;
 b:=public.blid_test_devices_v1('ENROLL',null,null,null,null,null);
 e:=(b->>'id')::uuid;
 perform pg_temp.device_call(b,'REQUEST');
 if pg_temp.device_call(a,'LINK',e)->>'status' is distinct from 'DENIED' then raise exception 'same session'; end if;
 reset role;
 if blid_core_v1_test.device_decide(v,'BOOTSTRAP',null,e,null)<>'DENIED' then raise exception 'second bootstrap'; end if;
 set local role authenticated;
 perform set_config('request.jwt.claims',second_claims::text,true);
 if pg_temp.device_call(b,'REQUEST')->>'status' is distinct from 'PENDING' then raise exception 'second'; end if;
 if pg_temp.device_call(b,'LINK',d)->>'status' is distinct from 'DENIED' then raise exception 'self authorisation'; end if;
 perform set_config('request.jwt.claims',claims::text,true);
 c:=public.blid_test_devices_v1('CHALLENGE',d,'LINK',e,null,null);
 n:=(c->>'nonce')::uuid;
 mac:=encode(extensions.hmac(convert_to(c->>'message','UTF8'),decode(a->>'material','hex'),'sha256'),'hex');
 if public.blid_test_devices_v1('PROVE',d,'LINK',gen_random_uuid(),n,mac)->>'status' is distinct from 'DENIED'
   then raise exception 'substitution'; end if;
 if public.blid_test_devices_v1('PROVE',d,'LINK',e,n,mac)->>'status' is distinct from 'DEVICE_REGISTERED'
   then raise exception 'link'; end if;
 if public.blid_test_devices_v1('PROVE',d,'LINK',e,n,mac)->>'status' is distinct from 'DENIED'
   then raise exception 'replay'; end if;
 perform set_config('request.jwt.claims',(claims||jsonb_build_object('sub',w,'session_id',sw))::text,true);
 if pg_temp.device_call(a,'LIST')->>'status' is distinct from 'DENIED' then raise exception 'foreign user'; end if;
 perform set_config('request.jwt.claims',second_claims::text,true);
 r:=pg_temp.device_call(b,'LIST');
 if jsonb_array_length(r->'devices') is distinct from 2 or r::text like '%material%' then raise exception 'inventory'; end if;
 c:=public.blid_test_devices_v1('CHALLENGE',e,'LIST',null,null,null);
 n:=(c->>'nonce')::uuid;
 mac:=encode(extensions.hmac(convert_to(c->>'message','UTF8'),decode(b->>'material','hex'),'sha256'),'hex');
 perform set_config('request.jwt.claims',claims::text,true);
 if pg_temp.device_call(a,'REVOKE',d)->>'status' is distinct from 'DENIED' then raise exception 'self revoke'; end if;
 if pg_temp.device_call(a,'REVOKE',e)->>'status' is distinct from 'DEVICE_REVOKED' then raise exception 'revoke'; end if;
 perform set_config('request.jwt.claims',second_claims::text,true);
 if public.blid_test_devices_v1('PROVE',e,'LIST',null,n,mac)->>'status' is distinct from 'DENIED'
    or pg_temp.device_call(b,'REQUEST')->>'status' is distinct from 'DENIED'
    or pg_temp.device_call(b,'LIST')->>'status' is distinct from 'DENIED' then raise exception 'revoked'; end if;
 reset role;
 if (select count(*) from blid_core_v1_test.device_events where blid=v)<>3
   or not blid_core_v1_test.device_is_active(v,d) or blid_core_v1_test.device_is_active(v,e)
   or not exists(select 1 from blid_core_v1_test.account_links where account_id=u and blid=v)
   then raise exception 'final state'; end if;
 insert into blid_core_v1_test.recovery_requests(blid,old_token,new_token,requested_at,expires_at)
   values(v,gen_random_uuid(),gen_random_uuid(),now(),now()+interval '72 hours');
 set local role authenticated;
 perform set_config('request.jwt.claims',claims::text,true);
 if pg_temp.device_call(a,'LIST')->>'status' is distinct from 'DENIED' then raise exception 'hold'; end if;
 reset role;
end $$;
select 'PASS' as device_security;
rollback;
