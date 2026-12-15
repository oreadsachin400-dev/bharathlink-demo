begin;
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
if not blid_call_test.live(emp,v) then raise exception 'authority'; end if;
if not exists(select from blid_call_test.context(d)) then raise exception 'caller'; end if;
perform set_config('request.jwt.claims',(claims||jsonb_build_object('sub',w,'session_id',foreign_s))::text,true);
if not exists(select from blid_call_test.context(other)) then raise exception 'receiver'; end if;
if x is null or y is null or x=y then raise exception 'SIM staging'; end if;
end $$;
select 'PASS' as result,4 as checks;
rollback;