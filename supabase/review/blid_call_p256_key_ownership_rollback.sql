begin;
create table blid_call_test.p256_key_candidate(device uuid primary key, account_id uuid not null references blid_core_v1_test.account_links(account_id), blid uuid not null references blid_core_v1_test.identities(blid), x text not null check(x ~ '^[A-Za-z0-9_-]{43}$'), y text not null check(y ~ '^[A-Za-z0-9_-]{43}$'), fingerprint text not null unique check(fingerprint ~ '^[A-Za-z0-9_-]{43}$'), revoked_at timestamptz, unique(x,y));
alter table blid_call_test.p256_key_candidate enable row level security;
revoke all on blid_call_test.p256_key_candidate from public,anon,authenticated,service_role,blid_call_runtime;
create function blid_call_test.p256_key_guard_candidate() returns trigger language plpgsql set search_path='' as $$
begin
if tg_op='DELETE' then raise exception 'terminal registry' using errcode='23514'; end if;
if tg_op='UPDATE' then
if (new.device,new.account_id,new.blid,new.x,new.y,new.fingerprint) is distinct from (old.device,old.account_id,old.blid,old.x,old.y,old.fingerprint) or old.revoked_at is not null then raise exception 'immutable registry' using errcode='23514'; end if;
return new;
end if;
if not exists(select from blid_core_v1_test.account_links l join blid_core_v1_test.identity_devices d on d.blid=l.blid where l.account_id=new.account_id and l.blid=new.blid and d.device_token=new.device and d.revoked_at is null) then raise exception 'ownership mismatch' using errcode='23514'; end if;
return new;
end $$;
create trigger key_guard before insert or update or delete on blid_call_test.p256_key_candidate for each row execute function blid_call_test.p256_key_guard_candidate();
revoke all on function blid_call_test.p256_key_guard_candidate() from public,anon,authenticated,service_role,blid_call_runtime;
do $$ declare u uuid; b uuid; d uuid; begin
select l.account_id,l.blid,i.device_token into strict u,b,d from blid_core_v1_test.account_links l join blid_core_v1_test.identity_devices i on i.blid=l.blid where i.revoked_at is null limit 1;
-- Shape-only synthetic coordinates; no cryptographic validity or trust claim.
insert into blid_call_test.p256_key_candidate values(d,u,b,repeat('A',43),repeat('B',43),repeat('C',43),null);
begin insert into blid_call_test.p256_key_candidate values(gen_random_uuid(),u,b,repeat('D',43),repeat('E',43),repeat('F',43),null); raise exception 'unknown device accepted'; exception when check_violation then null; end;
begin update blid_call_test.p256_key_candidate set x=repeat('D',43); raise exception 'key replacement accepted'; exception when check_violation then null; end;
begin update blid_call_test.p256_key_candidate set y=repeat('E',43); raise exception 'key replacement accepted'; exception when check_violation then null; end;
end $$;
select 'PASS' as result,4 as checks;
rollback;