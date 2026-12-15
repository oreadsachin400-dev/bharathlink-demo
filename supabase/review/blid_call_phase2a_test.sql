-- TEST rollback suite. Only fresh synthetic fixtures. No real session or hold touched.
begin;
-- Installed-version fixture suite. Use the generated rehearsal before installation.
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
create function pg_temp.call_org(d uuid,k bytea,op text,b uuid default null,qr text default null)
returns jsonb language plpgsql set search_path='' as $$
declare c jsonb; switch_role boolean:=current_user='postgres';
begin
 if switch_role then set local role authenticated; end if;
 c:=public.blid_test_call_v1(d,op,b,qr,null,null);
 if c->>'status'='CHALLENGE' then
  c:=public.blid_test_call_v1(d,op,b,qr,(c->>'nonce')::uuid,
    encode(extensions.hmac(convert_to(c->>'message','UTF8'),k,'sha256'),'hex'));
 end if;
 if switch_role then set local role postgres; end if;
 return c;
end $$;
do $$
declare
 u uuid:=gen_random_uuid(); w uuid:=gen_random_uuid(); v uuid:=gen_random_uuid(); z uuid:=gen_random_uuid();
 s uuid:=gen_random_uuid(); web uuid:=gen_random_uuid(); foreign_s uuid:=gen_random_uuid(); dead uuid:=gen_random_uuid();
 d uuid:=gen_random_uuid(); desk uuid:=gen_random_uuid(); other uuid:=gen_random_uuid(); moved uuid:=gen_random_uuid();
 k bytea:=extensions.gen_random_bytes(32); kw bytea:=extensions.gen_random_bytes(32);
 m uuid:=gen_random_uuid(); m2 uuid:=gen_random_uuid(); recycled uuid:=gen_random_uuid();
 a uuid:=gen_random_uuid(); a2 uuid:=gen_random_uuid(); ev uuid:=gen_random_uuid();
 x uuid; y uuid; temp_id uuid:=gen_random_uuid(); cred uuid:=gen_random_uuid(); rid uuid; n uuid; data jsonb; c jsonb;
 claims jsonb; browser_claims jsonb; mac text; qr text; lid uuid; sig text;
 org1 uuid; org2 uuid; bad uuid; adm uuid:=gen_random_uuid(); emp uuid:=gen_random_uuid();
 inv uuid; ticket jsonb; target jsonb; reviewer uuid:=gen_random_uuid(); allowed_until timestamptz:=now()+interval '15 minutes';
begin
 insert into auth.users(id,is_anonymous,email_confirmed_at) values(u,false,now()),(w,false,now());
 insert into auth.sessions(id,user_id,created_at) values(s,u,now()),(web,u,now()),(foreign_s,w,now()),(dead,u,now());
 insert into auth.refresh_tokens(session_id,user_id,token,revoked)
  select id,user_id::text,gen_random_uuid()::text,id=dead from auth.sessions where id in(s,web,foreign_s,dead);
 insert into blid_core_v1_test.identities(blid,synthetic_subject) values(v,gen_random_uuid()),(z,gen_random_uuid());
 insert into blid_core_v1_test.account_links(account_id,blid) values(u,v),(w,z);
 insert into blid_core_v1_test.identity_devices(device_token,blid) values(d,v),(desk,v),(other,z),(moved,v);
 insert into blid_core_v1_test.device_keys(id,account_id,blid,secret) values(d,u,v,k),(desk,u,v,kw),(other,w,z,kw),(moved,u,v,extensions.gen_random_bytes(32));
 insert into blid_core_v1_test.mobile_bindings(id,blid,number_token) values(m,v,recycled),(m2,z,gen_random_uuid());
 insert into blid_sim_test.channels values(d,'SIMULATED_NATIVE'),(desk,'WEB'),(other,'SIMULATED_NATIVE'),(moved,'SIMULATED_NATIVE');
 claims:=jsonb_build_object('role','authenticated','aud','authenticated','is_anonymous',false,
  'iss','https://fsdusofbpwdrdvgexxyw.supabase.co/auth/v1','exp',extract(epoch from now())+300,'sub',u,'session_id',s);
 browser_claims:=claims||jsonb_build_object('session_id',web);
 perform set_config('request.jwt.claims',claims::text,true);

 select id into org1 from blid_call_test.org where category='BANK';
 select id into org2 from blid_call_test.org where category='MSME';
 insert into blid_core_v1_test.identities(blid,synthetic_subject) values(reviewer,gen_random_uuid());
 perform pg_temp.ok('runtime policies only',(select count(*)=14 and
   bool_and(roles=array['blid_call_runtime'::name] and tablename<>'secret')
   from pg_policies where schemaname='blid_call_test'));
 perform pg_temp.ok('definer owner',(select prosecdef and proowner='blid_call_runtime'::regrole
   and proconfig @> array['search_path=""'] from pg_proc where oid=
   'blid_call_test.gateway(uuid,text,uuid,text,uuid,text)'::regprocedure));
 perform pg_temp.ok('invoker stays with executor',(select not prosecdef and proowner='postgres'::regrole
   from pg_proc where oid='public.blid_test_call_v1(uuid,text,uuid,text,uuid,text)'::regprocedure));
 perform pg_temp.ok('runtime limited',not exists(select from pg_roles where rolname='blid_call_runtime'
   and (rolcanlogin or rolsuper or rolcreaterole or rolcreatedb or rolinherit or rolbypassrls or rolreplication)));
 perform pg_temp.ok('no client runtime membership',not exists(select from pg_auth_members
   where member='blid_call_runtime'::regrole or (roleid='blid_call_runtime'::regrole and
    (member<>'postgres'::regrole or inherit_option or set_option or grantor='postgres'::regrole))));
 perform pg_temp.ok('no key access',not has_table_privilege('blid_call_runtime','blid_call_test.secret','SELECT')
   and not has_table_privilege('blid_call_runtime','blid_core_v1_test.device_keys','SELECT'));
 perform pg_temp.ok('no registry writes',not has_table_privilege('blid_call_runtime','blid_call_test.org','INSERT,UPDATE,DELETE')
   and not has_table_privilege('blid_call_runtime','blid_call_test.authority','INSERT,UPDATE,DELETE'));
 perform pg_temp.ok('no envelope changes',not has_column_privilege('blid_call_runtime','blid_call_test.calls','payload','UPDATE'));
 perform pg_temp.ok('private adapters closed',not exists(select from pg_proc f cross join pg_roles r
   where f.pronamespace='blid_call_test'::regnamespace and f.proname<>'gateway'
   and r.rolname in ('anon','authenticated','service_role') and has_function_privilege(r.oid,f.oid,'EXECUTE')));
 perform pg_temp.ok('service role denied',not has_function_privilege('service_role','public.blid_test_call_v1(uuid,text,uuid,text,uuid,text)','execute'));
 perform pg_temp.ok('public invoker',(select not prosecdef from pg_proc where oid='public.blid_test_call_v1(uuid,text,uuid,text,uuid,text)'::regprocedure));
 perform pg_temp.ok('registry verified',org1 is not null and org2 is not null);
 perform pg_temp.ok('private RLS',(select count(*)=8 and bool_and(relrowsecurity) from pg_class where relnamespace='blid_call_test'::regnamespace and relkind='r'));
 perform pg_temp.ok('directory write blocked',not has_table_privilege('authenticated','blid_call_test.org','UPDATE'));
 perform pg_temp.ok('employee write blocked',not has_table_privilege('authenticated','blid_call_test.authority','INSERT'));
 perform pg_temp.ok('keys private',not has_table_privilege('authenticated','blid_call_test.secret','SELECT'));
 insert into blid_call_test.org(name,category,domain,phone,dept,branch)
 values('TEST Mirror','PRIVATE','mirror.invalid','0000010400','Care','West') returning id into bad;
 perform pg_temp.ok('unverified hidden',blid_call_test.directory('Mirror')->'entries'='[]');
 begin
  insert into blid_call_test.org(name,category,domain,phone,dept,branch)
  values('TEST River Bank','PRIVATE','other.invalid','0000010500','Care','West');
  raise exception 'duplicate accepted'; exception when unique_violation then perform pg_temp.ok('impersonation',true);
 end;
 update blid_call_test.org set state='UNDER_REVIEW' where id=bad;
 begin
  update blid_call_test.org set state='VERIFIED',expires=allowed_until,evidence=array['CIN'] where id=bad;
  raise exception 'single proof accepted';
 exception when check_violation then perform pg_temp.ok('single proof rejected',true); end;
 insert into blid_call_test.authority(id,org,holder,issuer,designation,dept,scope,expires)
 values(adm,org1,z,reviewer,'ADMIN','Care','ADMIN',allowed_until);
 begin
  insert into blid_call_test.authority(org,holder,issuer,designation,dept,scope,expires)
  values(org1,v,v,'ADMIN','Care','ADMIN',allowed_until);
  raise exception 'self accepted';
 exception when check_violation then perform pg_temp.ok('self approval denied',true); end;
 begin
  insert into blid_call_test.authority(org,holder,issuer,parent,designation,dept,scope,expires)
   values(org2,v,z,adm,'CARE','Sales','ORG_CALL',allowed_until);
  raise exception 'accepted';
 exception when check_violation or raise_exception then
  if sqlerrm='accepted' then raise; end if;
  perform pg_temp.ok('cross org',true); end;
 begin
  insert into blid_call_test.authority(org,holder,issuer,parent,designation,dept,scope,expires)
   values(org1,v,reviewer,adm,'CARE','Care','ORG_CALL',allowed_until);
  raise exception 'accepted';
 exception when check_violation or raise_exception then
  if sqlerrm='accepted' then raise; end if;
  perform pg_temp.ok('unapproved issuer',true); end;
 begin
  insert into blid_call_test.authority(org,holder,issuer,parent,designation,dept,scope,expires)
   values(org1,v,z,adm,'CARE','Sales','ORG_CALL',allowed_until);
  raise exception 'accepted';
 exception when check_violation or raise_exception then
  if sqlerrm='accepted' then raise; end if;
  perform pg_temp.ok('department mismatch',true); end;
 begin
  insert into blid_call_test.authority(org,holder,issuer,parent,designation,dept,scope,expires)
   values(org1,v,z,adm,'ADMIN','Care','ORG_CALL',allowed_until);
  raise exception 'accepted';
 exception when check_violation or raise_exception then
  if sqlerrm='accepted' then raise; end if;
  perform pg_temp.ok('role escalation',true); end;
 begin
  insert into blid_call_test.authority(org,holder,issuer,parent,designation,dept,scope,expires)
   values(bad,v,z,adm,'CARE','Care','ORG_CALL',allowed_until);
  raise exception 'accepted';
 exception when check_violation or raise_exception then
  if sqlerrm='accepted' then raise; end if;
  perform pg_temp.ok('pending org',true); end;

 insert into blid_call_test.authority(id,org,holder,issuer,parent,designation,dept,scope,expires)
 values(emp,org1,v,z,adm,'CARE','Care','ORG_CALL',allowed_until);
 perform pg_temp.ok('authority live',blid_call_test.live(emp,v));
 perform pg_temp.ok('admin cannot call',not blid_call_test.live(adm,z));
 perform pg_temp.ok('different holder',not blid_call_test.live(emp,z));
 perform pg_temp.ok('anon denied',not has_function_privilege('anon','public.blid_test_call_v1(uuid,text,uuid,text,uuid,text)','execute'));
 perform pg_temp.ok('no private schema',not has_schema_privilege('authenticated','blid_call_test','usage'));
 set local role authenticated;
 data:=pg_temp.call_org(d,k,'SEARCH',null,'River');
 perform pg_temp.ok('signed search',data->'entries'->0->>'name'='TEST River Bank');
 perform pg_temp.ok('no private fields',data::text !~* 'blid|holder|secret|issuer|subject|aadhaar|@');
 perform pg_temp.ok('website lookup',pg_temp.call_org(d,k,'SEARCH',null,'river.invalid')->'entries'->0->>'callback'='0000010100');
 perform pg_temp.ok('number not proof',pg_temp.call_org(d,k,'SEARCH',null,'0000010100')->>'status'='DIRECTORY');
 perform pg_temp.ok('wildcards',pg_temp.call_org(d,k,'SEARCH',null,'%%%')->'entries'='[]');
 perform pg_temp.ok('no verify operation',pg_temp.call_org(d,k,'VERIFIED')->>'status'='DENIED');
 perform pg_temp.ok('missing SIM',pg_temp.call_org(d,k,'INVITE',m)->>'status'='SIM_REQUIRED');
 c:=public.blid_test_call_v1(d,'SEARCH',null,'River',null,null);
 n:=(c->>'nonce')::uuid;
 mac:=encode(extensions.hmac(convert_to(c->>'message','UTF8'),k,'sha256'),'hex');
 perform pg_temp.ok('substituted search denied',public.blid_test_call_v1(d,'SEARCH',null,'Grove',n,mac)->>'status'='DENIED');
 perform pg_temp.ok('challenge accepted',public.blid_test_call_v1(d,'SEARCH',null,'River',n,mac)->>'status'='DIRECTORY');
 perform pg_temp.ok('challenge replay denied',public.blid_test_call_v1(d,'SEARCH',null,'River',n,mac)->>'status'='DENIED');
 perform pg_temp.ok('wrong device key',pg_temp.call_org(d,kw,'SEARCH',null,'River')->>'status'='DENIED');
 reset role;
 x:=blid_sim_test.stage(v,m,d,1,'PHYSICAL',a);
 y:=blid_sim_test.stage(z,m2,other,1,'PHYSICAL',a2);
 perform blid_sim_test.observe(x,a,gen_random_uuid(),1,'PRESENT',clock_timestamp());
 perform blid_sim_test.observe(y,a2,gen_random_uuid(),1,'PRESENT',clock_timestamp());
 perform pg_temp.ok('caller SIM',pg_temp.call_sim(d,k,'BIND',x)->>'status'='BOUND');
 target:=claims||jsonb_build_object('sub',w,'session_id',foreign_s);
 perform set_config('request.jwt.claims',target::text,true);
 perform pg_temp.ok('receiver SIM',pg_temp.call_sim(other,kw,'BIND',y)->>'status'='BOUND');
 inv:=(pg_temp.call_org(other,kw,'INVITE',y)->>'invite')::uuid;
 perform pg_temp.ok('recipient invite',inv is not null);
 perform set_config('request.jwt.claims',claims::text,true);
 ticket:=pg_temp.call_org(d,k,'ISSUE',emp,inv||'/'||x);
 perform pg_temp.ok('call issued',ticket->>'status'='ISSUED');
 rid:=(ticket->>'call')::uuid; sig:=ticket->>'mac';
 perform pg_temp.ok('invite replay',pg_temp.call_org(d,k,'ISSUE',emp,inv||'/'||x)->>'status'='DENIED');
 perform pg_temp.ok('wrong recipient',pg_temp.call_org(d,k,'OPEN',rid,sig)->>'status'='DENIED');
 perform set_config('request.jwt.claims',(target||jsonb_build_object('session_id',web))::text,true);
 perform pg_temp.ok('wrong session',pg_temp.call_org(other,kw,'OPEN',rid,sig)->>'status'='DENIED');
 perform set_config('request.jwt.claims',target::text,true);
 insert into auth.sessions(id,user_id,created_at) values(temp_id,w,now());
 insert into auth.refresh_tokens(session_id,user_id,token,revoked) values(temp_id,w::text,gen_random_uuid()::text,false);
 perform set_config('request.jwt.claims',(target||jsonb_build_object('session_id',temp_id))::text,true);
 perform pg_temp.ok('same recipient wrong live session',pg_temp.call_org(other,kw,'OPEN',rid,sig)->>'status'='DENIED');
 perform set_config('request.jwt.claims',target::text,true);
 perform pg_temp.ok('forged signature',pg_temp.call_org(other,kw,'OPEN',rid,repeat('0',64))->>'status'='DENIED');
 begin
  update blid_call_test.calls set payload=payload||'{"role":"ADMIN"}' where id=rid;
  perform pg_temp.ok('tamper probe',pg_temp.call_org(other,kw,'OPEN',rid,sig)->>'status'='DENIED');
  raise division_by_zero;
 exception when division_by_zero then perform pg_temp.ok('modified payload',true); end;
 begin
  update blid_core_v1_test.identity_devices set revoked_at=clock_timestamp() where device_token=d;
  perform pg_temp.ok('probe',pg_temp.call_org(other,kw,'OPEN',rid,sig)->>'status'='DENIED');
  raise division_by_zero;
 exception when division_by_zero then perform pg_temp.ok('revoked caller device',true); end;
 begin
  update blid_call_test.authority set revoked=clock_timestamp() where id=emp;
  perform pg_temp.ok('probe',pg_temp.call_org(other,kw,'OPEN',rid,sig)->>'status'='REVOKED');
  raise division_by_zero;
 exception when division_by_zero then perform pg_temp.ok('revoked employee',true); end;
 begin
  update blid_call_test.authority set revoked=clock_timestamp() where id=adm;
  perform pg_temp.ok('probe',pg_temp.call_org(other,kw,'OPEN',rid,sig)->>'status'='REVOKED');
  raise division_by_zero;
 exception when division_by_zero then perform pg_temp.ok('revoked administrator',true); end;
 begin
  update blid_call_test.org set state='SUSPENDED' where id=org1;
  perform pg_temp.ok('probe',pg_temp.call_org(other,kw,'OPEN',rid,sig)->>'status'='DENIED');
  raise division_by_zero;
 exception when division_by_zero then perform pg_temp.ok('org suspended',true); end;
 begin
  update blid_call_test.org set state='REVOKED' where id=org1;
  perform pg_temp.ok('probe',pg_temp.call_org(other,kw,'OPEN',rid,sig)->>'status'='REVOKED');
  raise division_by_zero;
 exception when division_by_zero then perform pg_temp.ok('org revoked',true); end;
 begin
  update blid_call_test.calls set payload=payload||'{"exp":1}' where id=rid;
  select blid_call_test.mac(payload) into mac from blid_call_test.calls where id=rid;
  perform pg_temp.ok('probe',pg_temp.call_org(other,kw,'OPEN',rid,mac)->>'status'='DENIED');
  raise division_by_zero;
 exception when division_by_zero then perform pg_temp.ok('expired evidence',true); end;
 begin
  perform blid_sim_test.observe(x,a,gen_random_uuid(),2,'REMOVED',clock_timestamp());
  perform pg_temp.ok('probe',pg_temp.call_org(other,kw,'OPEN',rid,sig)->>'status'='DENIED');
  raise division_by_zero;
 exception when division_by_zero then perform pg_temp.ok('SIM removed',true); end;

 insert into blid_call_test.authority(id,org,holder,issuer,parent,designation,dept,scope,issued,expires)
 values(cred,org1,v,z,adm,'TEMPORARY','Care','ORG_CALL',clock_timestamp(),clock_timestamp()+interval '0.1 seconds');
 perform pg_sleep(0.12);
 perform pg_temp.ok('expired authority',not blid_call_test.live(cred,v));
 set local role authenticated;
 data:=pg_temp.call_org(other,kw,'OPEN',rid,sig);
 perform pg_temp.ok('signed call',data->>'status'='AUTHENTICATED' and data->>'authority'='CURRENT');
 perform pg_temp.ok('no personal data',data::text !~* 'blid|holder|secret|issuer|subject|aadhaar|@|[0-9a-f]{8}-');
 perform pg_temp.ok('replay',pg_temp.call_org(other,kw,'OPEN',rid,sig)->>'status'='DENIED');
 perform pg_temp.ok('report',pg_temp.call_org(other,kw,'REPORT',rid)->>'status'='RECORDED');
 perform pg_temp.ok('block',pg_temp.call_org(other,kw,'BLOCK',rid)->>'status'='RECORDED');
 inv:=(pg_temp.call_org(other,kw,'INVITE',y)->>'invite')::uuid;
 perform set_config('request.jwt.claims',claims::text,true);
 perform pg_temp.ok('blocked caller',inv is not null and pg_temp.call_org(d,k,'ISSUE',emp,inv||'/'||x)->>'status'='DENIED');
 for n in 1..20 loop data:=pg_temp.call_org(d,k,'SEARCH',null,'River'); end loop;
 perform pg_temp.ok('budget',data->>'status'='DENIED');
 reset role;
 perform pg_temp.ok('BLIDs intact',(select count(*)=2 from blid_core_v1_test.account_links where (account_id,blid) in ((u,v),(w,z))));
end $$;
select count(*) as passed from passed;
rollback;
