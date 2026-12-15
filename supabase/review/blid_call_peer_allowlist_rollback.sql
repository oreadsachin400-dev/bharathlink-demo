begin;
create or replace function blid_call_test.ready(v uuid,s uuid,d uuid,b uuid) returns boolean language sql security definer set search_path='' as $$
select exists(select from blid_core_v1_test.account_links l where l.blid=v and blid_call_test.test_access_allowed(l.account_id,v,d) and blid_sim_test.act(l.account_id,v,s,d,'USE',b,null)->>'status'='SIMULATED_ACCESS')
$$;
grant execute on function public.blid_test_call_v1(uuid,text,uuid,text,uuid,text) to authenticated;
grant blid_call_runtime to postgres with set true, inherit false, admin false granted by postgres;
set local role blid_call_runtime;
grant execute on function blid_call_test.gateway(uuid,text,uuid,text,uuid,text) to authenticated;
reset role;
revoke blid_call_runtime from postgres granted by postgres;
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
insert into blid_core_v1_test.identities(blid,synthetic_subject) values(reviewer,gen_random_uuid());
insert into blid_call_test.authority(id,org,holder,issuer,designation,dept,scope,expires) values(adm,org1,z,reviewer,'ADMIN','Care','ADMIN',allowed_until);
insert into blid_call_test.authority(id,org,holder,issuer,parent,designation,dept,scope,expires) values(emp,org1,v,z,adm,'CARE','Care','ORG_CALL',allowed_until);
insert into blid_call_test.test_access values(u,v,d,allowed_until,null),(w,z,other,allowed_until,null);
x:=blid_sim_test.stage(v,m,d,1,'PHYSICAL',a);
y:=blid_sim_test.stage(z,m2,other,1,'PHYSICAL',a2);
perform blid_sim_test.observe(x,a,gen_random_uuid(),1,'PRESENT',clock_timestamp());
perform blid_sim_test.observe(y,a2,gen_random_uuid(),1,'PRESENT',clock_timestamp());

perform set_config('request.jwt.claims',claims::text,true);
if pg_temp.call_sim(d,k,'BIND',x)->>'status' is distinct from 'BOUND' then raise exception 'caller bind'; end if;
target:=claims||jsonb_build_object('sub',w,'session_id',foreign_s);
perform set_config('request.jwt.claims',target::text,true);
if pg_temp.call_sim(other,kw,'BIND',y)->>'status' is distinct from 'BOUND' then raise exception 'receiver bind'; end if;
inv:=(pg_temp.call_org(other,kw,'INVITE',y)->>'invite')::uuid;
if inv is null then raise exception 'invite'; end if;
perform set_config('request.jwt.claims',claims::text,true);
ticket:=pg_temp.call_org(d,k,'ISSUE',emp,inv||'/'||x);
if ticket->>'status' is distinct from 'ISSUED' then raise exception 'issue'; end if;
rid:=(ticket->>'call')::uuid; sig:=ticket->>'mac';
perform set_config('request.jwt.claims',target::text,true);
begin
 update blid_call_test.authority set revoked=clock_timestamp() where id=emp;
 if pg_temp.call_org(other,kw,'OPEN',rid,sig)->>'status' is distinct from 'REVOKED' then raise exception 'revocation'; end if;
 raise division_by_zero;
exception when division_by_zero then null; end;
begin
update blid_call_test.test_access set revoked_at=clock_timestamp() where account_id=u;
if pg_temp.call_org(other,kw,'OPEN',rid,sig)->>'status' is distinct from 'DENIED' then raise exception 'caller allowlist revocation'; end if;
raise division_by_zero;
exception when division_by_zero then null; end;
data:=pg_temp.call_org(other,kw,'OPEN',rid,sig);
if data->>'status' is distinct from 'AUTHENTICATED' or data->>'authority' is distinct from 'CURRENT' or data->>'origin' is distinct from 'SYNTHETIC_TEST_ONLY' then raise exception 'open'; end if;
if pg_temp.call_org(other,kw,'OPEN',rid,sig)->>'status' is distinct from 'DENIED' then raise exception 'replay'; end if;
end $$;
select 'PASS' as result,8 as checks;
rollback;