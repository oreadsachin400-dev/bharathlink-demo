-- TEST rollback suite. Only fresh synthetic fixtures. No real session or hold touched.
begin;
-- MIGRATION
create temp table passed(name text primary key) on commit drop;
grant insert on passed to authenticated;
create function pg_temp.ok(label text, good boolean) returns void language plpgsql as $$
begin
 if good is not true then raise exception 'FAIL %',label; end if;
 insert into pg_temp.passed values(label);
end $$;
create function pg_temp.call_sim(d uuid,k bytea,op text,b uuid default null,qr text default null)
returns jsonb language plpgsql set search_path='' as $$
declare c jsonb;
begin
 c:=public.blid_test_sim_v1(d,op,b,qr,null,null);
 if c->>'status' is distinct from 'CHALLENGE' then return c; end if;
 return public.blid_test_sim_v1(d,op,b,qr,(c->>'nonce')::uuid,
   encode(extensions.hmac(convert_to(c->>'message','UTF8'),k,'sha256'),'hex'));
end $$;
do $$
declare
 u uuid:=gen_random_uuid(); w uuid:=gen_random_uuid(); v uuid:=gen_random_uuid(); z uuid:=gen_random_uuid();
 s uuid:=gen_random_uuid(); web uuid:=gen_random_uuid(); foreign_s uuid:=gen_random_uuid(); dead uuid:=gen_random_uuid();
 d uuid:=gen_random_uuid(); desk uuid:=gen_random_uuid(); other uuid:=gen_random_uuid(); moved uuid:=gen_random_uuid();
 k bytea:=extensions.gen_random_bytes(32); kw bytea:=extensions.gen_random_bytes(32);
 m uuid:=gen_random_uuid(); m2 uuid:=gen_random_uuid(); recycled uuid:=gen_random_uuid();
 a uuid:=gen_random_uuid(); a2 uuid:=gen_random_uuid(); ev uuid:=gen_random_uuid();
 x uuid; y uuid; temp_id uuid; cred uuid; rid uuid; n uuid; data jsonb; c jsonb;
 claims jsonb; browser_claims jsonb; mac text; qr text; lid uuid; sig text;
begin
 perform pg_temp.ok('anon blocked',not has_function_privilege('anon','public.blid_test_sim_v1(uuid,text,uuid,text,uuid,text)','execute'));
 perform pg_temp.ok('issuer private',not has_function_privilege('authenticated','blid_sim_test.observe(uuid,uuid,uuid,bigint,text,timestamptz)','execute'));
 perform pg_temp.ok('no client schema',not has_schema_privilege('authenticated','blid_sim_test','usage'));
 perform pg_temp.ok('RLS all six tables',(select count(*)=6 and bool_and(relrowsecurity) from pg_class where relnamespace='blid_sim_test'::regnamespace and relkind='r'));
 insert into auth.users(id,is_anonymous,email_confirmed_at) values(u,false,now()),(w,false,now());
 insert into auth.sessions(id,user_id,created_at) values(s,u,now()),(web,u,now()),(foreign_s,w,now()),(dead,u,now());
 insert into auth.refresh_tokens(session_id,user_id,token,revoked)
  select id,user_id::text,gen_random_uuid()::text,id=dead from auth.sessions where id in(s,web,foreign_s,dead);
 insert into blid_core_v1_test.identities(blid,synthetic_subject) values(v,gen_random_uuid()),(z,gen_random_uuid());
 insert into blid_core_v1_test.account_links(account_id,blid) values(u,v),(w,z);
 insert into blid_core_v1_test.identity_devices(device_token,blid) values(d,v),(desk,v),(other,z),(moved,v);
 insert into blid_core_v1_test.device_keys(id,account_id,blid,secret) values(d,u,v,k),(desk,u,v,kw),(other,w,z,extensions.gen_random_bytes(32)),(moved,u,v,extensions.gen_random_bytes(32));
 insert into blid_core_v1_test.mobile_bindings(id,blid,number_token) values(m,v,recycled),(m2,v,gen_random_uuid());
 insert into blid_sim_test.channels values(d,'SIMULATED_NATIVE'),(desk,'WEB'),(other,'SIMULATED_NATIVE'),(moved,'SIMULATED_NATIVE');
 claims:=jsonb_build_object('role','authenticated','aud','authenticated','is_anonymous',false,
  'iss','https://fsdusofbpwdrdvgexxyw.supabase.co/auth/v1','exp',extract(epoch from now())+300,'sub',u,'session_id',s);
 browser_claims:=claims||jsonb_build_object('session_id',web);
 perform set_config('request.jwt.claims',claims::text,true);
 perform pg_temp.ok('foreign device stage',blid_sim_test.stage(v,m,other,1,'PHYSICAL',a) is null);
 perform pg_temp.ok('web cannot be native',blid_sim_test.stage(v,m,desk,1,'PHYSICAL',a) is null);
 x:=blid_sim_test.stage(v,m,d,1,'PHYSICAL',a);
 perform pg_temp.ok('registered pending',x is not null and blid_sim_test.effective(x,v,d)='UNKNOWN');
 perform pg_temp.ok('duplicate binding refused',blid_sim_test.stage(v,m,moved,1,'PHYSICAL',gen_random_uuid()) is null);
 perform pg_temp.ok('slot conflict',blid_sim_test.stage(v,m2,d,1,'ESIM',a2) is null);
 perform pg_temp.ok('missing evidence',pg_temp.call_sim(d,k,'BIND',x)->>'status'='DENIED');
 perform pg_temp.ok('wrong credential',blid_sim_test.observe(x,a2,ev,1,'PRESENT',clock_timestamp())='DENIED');
 perform pg_temp.ok('null observation',blid_sim_test.observe(x,a,ev,1,'PRESENT',null)='UNKNOWN');
 perform pg_temp.ok('duplicate evidence',blid_sim_test.observe(x,a,ev,2,'PRESENT',clock_timestamp())='DENIED');
 perform pg_temp.ok('out of order',blid_sim_test.observe(x,a,gen_random_uuid(),1,'PRESENT',clock_timestamp())='DENIED');
 perform pg_temp.ok('future evidence',blid_sim_test.observe(x,a,gen_random_uuid(),2,'PRESENT',now()+interval '1 hour')='UNKNOWN');
 perform pg_temp.ok('wrong form',blid_sim_test.observe(x,a,gen_random_uuid(),3,'ESIM_ACTIVE',clock_timestamp())='UNVERIFIED');
 perform pg_temp.ok('synthetic presence',blid_sim_test.observe(x,a,gen_random_uuid(),4,'PRESENT',clock_timestamp())='VERIFIED');
 c:=public.blid_test_sim_v1(d,'BIND',x,null,null,null);
 n:=(c->>'nonce')::uuid;
 mac:=encode(extensions.hmac(convert_to(c->>'message','UTF8'),k,'sha256'),'hex');
 update blid_sim_test.nonces set issued=now()-interval '2 minutes' where id=n;
 perform pg_temp.ok('expired challenge',public.blid_test_sim_v1(d,'BIND',x,null,n,mac)->>'status'='DENIED');
 set local role authenticated;
 perform pg_temp.ok('client verification flag denied',pg_temp.call_sim(d,k,'VERIFIED',x)->>'status'='DENIED');
 perform pg_temp.ok('wrong HMAC',pg_temp.call_sim(d,kw,'BIND',x)->>'status'='DENIED');
 c:=public.blid_test_sim_v1(d,'BIND',x,null,null,null);
 n:=(c->>'nonce')::uuid;
 mac:=encode(extensions.hmac(convert_to(c->>'message','UTF8'),k,'sha256'),'hex');
 perform set_config('request.jwt.claims',browser_claims::text,true);
 perform pg_temp.ok('cross session replay',public.blid_test_sim_v1(d,'BIND',x,null,n,mac)->>'status'='DENIED');
 perform set_config('request.jwt.claims',(claims||jsonb_build_object('sub',w,'session_id',foreign_s))::text,true);
 perform pg_temp.ok('foreign account',pg_temp.call_sim(d,k,'BIND',x)->>'status'='DENIED');
 perform set_config('request.jwt.claims',(claims||jsonb_build_object('session_id',dead))::text,true);
 perform pg_temp.ok('revoked Auth session',pg_temp.call_sim(d,k,'BIND',x)->>'status'='DENIED');
 perform set_config('request.jwt.claims',(claims||jsonb_build_object('exp',1))::text,true);
 perform pg_temp.ok('expired JWT',pg_temp.call_sim(d,k,'BIND',x)->>'status'='DENIED');
 perform set_config('request.jwt.claims',claims::text,true);
 perform pg_temp.ok('target substitution',public.blid_test_sim_v1(d,'BIND',m2,null,n,mac)->>'status'='DENIED');
 perform pg_temp.ok('bind exact credential',public.blid_test_sim_v1(d,'BIND',x,null,n,mac)->>'status'='BOUND');
 perform pg_temp.ok('challenge replay',public.blid_test_sim_v1(d,'BIND',x,null,n,mac)->>'status'='DENIED');
 perform pg_temp.ok('native access',pg_temp.call_sim(d,k,'USE',x)->>'status'='SIMULATED_ACCESS');
 perform set_config('request.jwt.claims',browser_claims::text,true);
 perform pg_temp.ok('different native session denied',pg_temp.call_sim(d,k,'USE',x)->>'status'='DENIED');
 data:=pg_temp.call_sim(desk,kw,'PAIR');
 lid:=(data->>'id')::uuid; qr:=data->>'qr';
 perform pg_temp.ok('qr entropy',length(qr)=64);
 perform pg_temp.ok('unlinked web denied',pg_temp.call_sim(desk,kw,'USE',lid)->>'status'='DENIED');
 perform set_config('request.jwt.claims',claims::text,true);
 perform pg_temp.ok('forged QR',pg_temp.call_sim(d,k,'RELINK',x,repeat('0',64))->>'status'='DENIED');
 perform pg_temp.ok('secure QR link',pg_temp.call_sim(d,k,'RELINK',x,qr)->>'status'='LINKED');
 perform pg_temp.ok('QR replay',pg_temp.call_sim(d,k,'RELINK',x,qr)->>'status'='DENIED');
 perform set_config('request.jwt.claims',browser_claims::text,true);
 perform pg_temp.ok('web access',pg_temp.call_sim(desk,kw,'USE',lid)->>'status'='SIMULATED_ACCESS');
 reset role;
 perform set_config('request.jwt.claims',claims::text,true);
 perform pg_temp.ok('web link session isolated',pg_temp.call_sim(desk,kw,'USE',lid)->>'status'='DENIED');
 perform set_config('request.jwt.claims',browser_claims::text,true);
 perform pg_temp.ok('six hour limit',(select expires-consumed=interval '6 hours' from blid_sim_test.links where id=lid));
 update blid_sim_test.links set issued=now()-interval '7 hours',consumed=now()-interval '7 hours',expires=now()-interval '1 hour' where id=lid;
 update blid_sim_test.bindings set activated=now()-interval '8 hours' where id=x;
 perform pg_temp.ok('expired web denied',pg_temp.call_sim(desk,kw,'USE',lid)->>'status'='DENIED');
 perform set_config('request.jwt.claims',claims::text,true);
 perform pg_temp.ok('no native web cap',pg_temp.call_sim(d,k,'USE',x)->>'status'='SIMULATED_ACCESS');
 perform set_config('request.jwt.claims',browser_claims::text,true);
 data:=pg_temp.call_sim(desk,kw,'PAIR');
 update blid_sim_test.links set issued=now()-interval '2 minutes' where id=(data->>'id')::uuid;
 perform set_config('request.jwt.claims',claims::text,true);
 perform pg_temp.ok('expired QR',pg_temp.call_sim(d,k,'RELINK',x,data->>'qr')->>'status'='DENIED');
 perform set_config('request.jwt.claims',browser_claims::text,true);
 data:=pg_temp.call_sim(desk,kw,'PAIR'); lid:=(data->>'id')::uuid;
 perform set_config('request.jwt.claims',claims::text,true);
 perform pg_temp.ok('fresh relink',pg_temp.call_sim(d,k,'RELINK',x,data->>'qr')->>'status'='LINKED');
 perform set_config('request.jwt.claims',browser_claims::text,true);
 perform pg_temp.ok('web logout',pg_temp.call_sim(desk,kw,'LOGOUT',lid)->>'status'='REVOKED');
 perform pg_temp.ok('logout final',pg_temp.call_sim(desk,kw,'USE',lid)->>'status'='DENIED');
 data:=pg_temp.call_sim(desk,kw,'PAIR'); lid:=(data->>'id')::uuid;
 perform set_config('request.jwt.claims',claims::text,true);
 perform pg_temp.ok('link after logout',pg_temp.call_sim(d,k,'RELINK',x,data->>'qr')->>'status'='LINKED');
 perform pg_temp.ok('roaming present',blid_sim_test.observe(x,a,gen_random_uuid(),5,'ROAMING_PRESENT',clock_timestamp())='VERIFIED');
 perform pg_temp.ok('roaming access',pg_temp.call_sim(d,k,'USE',x)->>'status'='SIMULATED_ACCESS');
 perform pg_temp.ok('web remains valid on fresh roaming proof',
    blid_sim_test.act(u,v,web,desk,'USE',lid,null)->>'status'='SIMULATED_ACCESS');
 perform pg_temp.ok('removed',blid_sim_test.observe(x,a,gen_random_uuid(),6,'REMOVED',clock_timestamp())='UNVERIFIED');
 perform pg_temp.ok('removed native denied',pg_temp.call_sim(d,k,'USE',x)->>'status'='DENIED');
 perform set_config('request.jwt.claims',browser_claims::text,true);
 perform pg_temp.ok('removed web denied',pg_temp.call_sim(desk,kw,'USE',lid)->>'status'='DENIED');
 perform set_config('request.jwt.claims',claims::text,true);
 perform pg_temp.ok('port requires recheck',blid_sim_test.observe(x,a,gen_random_uuid(),7,'PORT',clock_timestamp())='UNVERIFIED');
 perform pg_temp.ok('port new presence',blid_sim_test.observe(x,a,gen_random_uuid(),8,'PRESENT',clock_timestamp())='VERIFIED');
 perform pg_temp.ok('port rebind',pg_temp.call_sim(d,k,'BIND',x)->>'status'='BOUND');
 y:=blid_sim_test.stage(v,m2,d,2,'ESIM',a2);
 perform pg_temp.ok('eSIM activation',blid_sim_test.observe(y,a2,gen_random_uuid(),1,'ESIM_ACTIVE',clock_timestamp())='VERIFIED');
 perform pg_temp.ok('dual SIM',pg_temp.call_sim(d,k,'BIND',y)->>'status'='BOUND');
 perform pg_temp.ok('multiple active numbers',(select count(*)=2 from blid_sim_test.bindings where owner_id=v and activated is not null));
 perform pg_temp.ok('eSIM migration retire',blid_sim_test.observe(y,a2,gen_random_uuid(),2,'MIGRATED_OUT',clock_timestamp())='REVOKED');
 perform pg_temp.ok('eSIM original terminal',blid_sim_test.stage(v,m2,moved,1,'ESIM',a2) is null);
 cred:=gen_random_uuid();
 y:=blid_sim_test.stage(v,m2,moved,1,'ESIM',cred);
 perform pg_temp.ok('new eSIM requires proof',blid_sim_test.effective(y,v,moved)='UNKNOWN');
 perform pg_temp.ok('fresh eSIM on different trusted device',blid_sim_test.observe(y,cred,gen_random_uuid(),1,'ESIM_ACTIVE',clock_timestamp())='VERIFIED');
 perform pg_temp.ok('foreign revoke refused',pg_temp.call_sim(d,k,'REVOKE',y)->>'status'='DENIED');
 perform pg_temp.ok('native session logout',pg_temp.call_sim(d,k,'LOGOUT',x)->>'status'='REVOKED');
 perform pg_temp.ok('logout requires new evidence',pg_temp.call_sim(d,k,'BIND',x)->>'status'='DENIED');
 perform pg_temp.ok('unknown after malformed event',blid_sim_test.observe(x,a,gen_random_uuid(),9,'INVALID',clock_timestamp())='UNKNOWN');
 perform pg_temp.ok('gap denied',blid_sim_test.observe(x,a,gen_random_uuid(),11,'PRESENT',clock_timestamp())='UNKNOWN');
 perform pg_temp.ok('owner revoke',pg_temp.call_sim(d,k,'REVOKE',x)->>'status'='REVOKED');
 perform pg_temp.ok('terminal credential',blid_sim_test.observe(x,a,gen_random_uuid(),9,'PRESENT',clock_timestamp())='DENIED');
 foreach sig in array array['DEACTIVATED','SWAPPED','REPLACED','MOVED','LOST'] loop
   a:=gen_random_uuid(); x:=blid_sim_test.stage(v,m,d,1,'PHYSICAL',a);
   perform blid_sim_test.observe(x,a,gen_random_uuid(),1,'PRESENT',clock_timestamp());
   perform pg_temp.ok(sig||' precondition',pg_temp.call_sim(d,k,'BIND',x)->>'status'='BOUND');
   perform pg_temp.ok(sig,blid_sim_test.observe(x,a,gen_random_uuid(),2,sig,clock_timestamp())='REVOKED');
   perform pg_temp.ok(sig||' blocked',pg_temp.call_sim(d,k,'USE',x)->>'status'='DENIED');
 end loop;
 perform set_config('request.jwt.claims',browser_claims::text,true);
 data:=pg_temp.call_sim(desk,kw,'PAIR');
 perform pg_temp.ok('new web session needs QR',pg_temp.call_sim(desk,kw,'USE',(data->>'id')::uuid)->>'status'='DENIED');
 update auth.refresh_tokens set revoked=true where session_id=web;
 perform pg_temp.ok('web session revoked',pg_temp.call_sim(desk,kw,'PAIR')->>'status'='DENIED');
 perform set_config('request.jwt.claims',claims::text,true);
 perform pg_temp.ok('lost needs recovery',blid_sim_test.stage(v,m,d,1,'PHYSICAL',gen_random_uuid()) is null);
 rid:=blid_core_v1_test.begin_recovery(v,recycled,gen_random_uuid());
 insert into blid_core_v1_test.recovery_evidence values(gen_random_uuid(),rid,'INDEPENDENT_PERSON_MATCH',v,null,clock_timestamp());
 perform pg_temp.ok('real hold honored',blid_core_v1_test.complete_recovery(rid)='SECURITY_HOLD');
 perform pg_temp.ok('hold blocks status',pg_temp.call_sim(d,k,'STATUS')->>'status'='DENIED');
 perform pg_temp.ok('hold blocks rebind',blid_sim_test.effective(y,v,moved)='UNVERIFIED');
 -- Independent number-reuse fixture. No cancellation or change to any hold.
 update blid_core_v1_test.mobile_bindings set unbound_at=clock_timestamp() where id=m2;
 insert into blid_core_v1_test.mobile_bindings(blid,number_token)
   select z,number_token from blid_core_v1_test.mobile_bindings where id=m2 returning id into temp_id;
 perform pg_temp.ok('old epoch invalidated',blid_sim_test.effective(y,v,moved)='REVOKED');
 perform pg_temp.ok('recycled credential cannot transfer',blid_sim_test.stage(z,temp_id,other,1,'ESIM',cred) is null);
 x:=blid_sim_test.stage(z,temp_id,other,1,'PHYSICAL',gen_random_uuid());
 perform pg_temp.ok('recycled fresh independent binding',blid_sim_test.effective(x,z,other)='UNKNOWN');
 update blid_sim_test.bindings set state='VERIFIED',observed=now()-interval '3 minutes',until_at=now()-interval '1 minute' where id=x;
 perform pg_temp.ok('expired proof',blid_sim_test.effective(x,z,other)='EXPIRED');
 update blid_core_v1_test.identity_devices set revoked_at=clock_timestamp() where device_token=other;
 perform pg_temp.ok('revoked device',blid_sim_test.effective(x,z,other)='REVOKED');
 perform pg_temp.ok('ownership unchanged',(select count(*)=2 from blid_core_v1_test.account_links where (account_id,blid) in ((u,v),(w,z))));
 perform pg_temp.ok('audit and notification paired',(select count(*)>10 and count(*)=count(q.event_id)
    from blid_sim_test.events ev left join blid_sim_test.outbox q using(event_id) where owner_id in(v,z)));
end $$;
select count(*) passed from pg_temp.passed;
rollback;
