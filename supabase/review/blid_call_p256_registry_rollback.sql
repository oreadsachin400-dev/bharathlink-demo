begin;
create table blid_call_test.p256_registry_candidate(device uuid primary key,account_id uuid not null,blid uuid not null,fingerprint text not null unique check(fingerprint ~ '^[A-Za-z0-9_-]{43}$'),revoked_at timestamptz);
alter table blid_call_test.p256_registry_candidate enable row level security;
revoke all on blid_call_test.p256_registry_candidate from public,anon,authenticated,service_role,blid_call_runtime;
create function blid_call_test.p256_registry_guard_candidate() returns trigger language plpgsql set search_path='' as $$begin
if tg_op='DELETE' then raise exception 'terminal registry' using errcode='23514'; end if;
if (new.device,new.account_id,new.blid,new.fingerprint) is distinct from (old.device,old.account_id,old.blid,old.fingerprint) or old.revoked_at is not null then raise exception 'immutable registry' using errcode='23514'; end if;
return new; end$$;
create trigger registry_guard before update or delete on blid_call_test.p256_registry_candidate for each row execute function blid_call_test.p256_registry_guard_candidate();
revoke all on function blid_call_test.p256_registry_guard_candidate() from public,anon,authenticated,service_role,blid_call_runtime;
do $$ declare d uuid:=gen_random_uuid(); u uuid:=gen_random_uuid(); b uuid:=gen_random_uuid(); begin
insert into blid_call_test.p256_registry_candidate values(d,u,b,repeat('A',43),null);
begin insert into blid_call_test.p256_registry_candidate values(gen_random_uuid(),u,b,repeat('A',43),null); raise exception 'duplicate accepted'; exception when unique_violation then null; end;
begin update blid_call_test.p256_registry_candidate set fingerprint=repeat('B',43); raise exception 'replacement accepted'; exception when check_violation then null; end;
begin update blid_call_test.p256_registry_candidate set account_id=gen_random_uuid(); raise exception 'account change accepted'; exception when check_violation then null; end;
begin update blid_call_test.p256_registry_candidate set blid=gen_random_uuid(); raise exception 'BLID change accepted'; exception when check_violation then null; end;
update blid_call_test.p256_registry_candidate set revoked_at=clock_timestamp();
begin update blid_call_test.p256_registry_candidate set revoked_at=null; raise exception 'reactivation accepted'; exception when check_violation then null; end;
begin delete from blid_call_test.p256_registry_candidate; raise exception 'delete accepted'; exception when check_violation then null; end;
end$$;
select 'PASS' as result,6 as negative_checks; rollback;