begin; create table blid_call_test.test_access(account_id uuid not null,blid uuid not null,device_id uuid not null,expires_at timestamptz not null,revoked_at timestamptz,primary key(account_id,blid,device_id));
alter table blid_call_test.test_access enable row level security;
revoke all on blid_call_test.test_access from public,anon,authenticated,service_role,blid_call_runtime;
create function blid_call_test.test_access_allowed(u uuid,v uuid,d uuid) returns boolean language sql security definer set search_path='' as $$ select exists(select from blid_call_test.test_access a where a.account_id=u and a.blid=v and a.device_id=d and a.revoked_at is null and a.expires_at>clock_timestamp()) $$;
revoke all on function blid_call_test.test_access_allowed(uuid,uuid,uuid) from public,anon,authenticated,service_role,blid_call_runtime;

do $$ declare u uuid:=gen_random_uuid(); v uuid:=gen_random_uuid(); d uuid:=gen_random_uuid(); begin
if blid_call_test.test_access_allowed(u,v,d) then raise exception 'default deny'; end if;
insert into blid_call_test.test_access values(u,v,d,now()+interval '1 hour',null);
if not blid_call_test.test_access_allowed(u,v,d) then raise exception 'valid'; end if;
if blid_call_test.test_access_allowed(gen_random_uuid(),v,d) or blid_call_test.test_access_allowed(u,gen_random_uuid(),d) or blid_call_test.test_access_allowed(u,v,gen_random_uuid()) then raise exception 'mismatch'; end if;
update blid_call_test.test_access set expires_at=now()-interval '1 second';
if blid_call_test.test_access_allowed(u,v,d) then raise exception 'expired'; end if;
update blid_call_test.test_access set expires_at=now()+interval '1 hour',revoked_at=now();
if blid_call_test.test_access_allowed(u,v,d) then raise exception 'revoked'; end if;
end $$;
select 'PASS' as result,7 as checks; rollback;