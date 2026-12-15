begin; create table blid_call_test.test_access(account_id uuid not null,blid uuid not null,device_id uuid not null,expires_at timestamptz not null,revoked_at timestamptz,primary key(account_id,blid,device_id));
alter table blid_call_test.test_access enable row level security;
revoke all on blid_call_test.test_access from public,anon,authenticated,service_role,blid_call_runtime;
create function blid_call_test.test_access_allowed(u uuid,v uuid,d uuid) returns boolean language sql security definer set search_path='' as $$ select exists(select from blid_call_test.test_access a where a.account_id=u and a.blid=v and a.device_id=d and a.revoked_at is null and a.expires_at>clock_timestamp()) $$;
revoke all on function blid_call_test.test_access_allowed(uuid,uuid,uuid) from public,anon,authenticated,service_role,blid_call_runtime;

create or replace function blid_call_test.context(d uuid)
returns table(person uuid,subject uuid,sid uuid)
language plpgsql security definer set search_path='' as $$
begin
 person:=(blid_core_v1_test.read_my_profile_v2()->>'blid')::uuid;
 subject:=auth.uid(); sid:=(auth.jwt()->>'session_id')::uuid;
 if person is not null and blid_call_test.test_access_allowed(subject,person,d)
 and blid_sim_test.allowed(person,d)
 and blid_core_v1_test.device_session_live(subject,sid)
 and (auth.jwt()->>'exp')::numeric>extract(epoch from clock_timestamp())
 and exists(select from blid_core_v1_test.device_keys k where k.id=d and k.account_id=subject and k.blid=person)
 then return next; end if;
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


if exists(select from blid_call_test.context(d)) then raise exception 'unapproved'; end if;
insert into blid_call_test.test_access values(u,v,d,now()+interval '1 hour',null);
if not exists(select from blid_call_test.context(d)) then raise exception 'approved'; end if;
if exists(select from blid_call_test.context(desk)) then raise exception 'unapproved device'; end if;
update blid_call_test.test_access set revoked_at=now() where account_id=u;
if exists(select from blid_call_test.context(d)) then raise exception 'revoked'; end if;
end $$;
select 'PASS' as result,4 as checks;
rollback;