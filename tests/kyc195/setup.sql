-- Disposable socket-only fixture. Never a Supabase migration.
begin;
do $$begin
 if current_user <> 'fixture195' or current_database()<>'postgres'
    or current_setting('listen_addresses')<>'' then raise exception 'private fixture only'; end if;
end$$;
revoke all on database postgres from public;
revoke all on schema public from public;
create role anon;
create role authenticated;
create role service_role;
create role owner195;
create role gateway195 login;
create role verifier195 login;
grant connect on database postgres to gateway195,verifier195,authenticated;
grant create on database postgres to owner195;
set local role owner195;
alter default privileges revoke execute on functions from public;
\ir ../../supabase/sql/blid_core_v1_isolated_test.sql
\ir ../../supabase/sql/blid_mobile_bindings_isolated_test.sql
\ir ../../supabase/sql/blid_devices_isolated_test.sql

-- TEST schema constraints mirrored from read-only catalog inspection.
create table blid_core_v1_test.account_links(
 account_id uuid primary key, blid uuid unique not null references blid_core_v1_test.identities,
 linked_at timestamptz not null default clock_timestamp());
create schema kyc_ledger_test;
create table kyc_ledger_test.challenges(
 id uuid primary key, account_id uuid not null,
 expires_at timestamptz not null, consumed_at timestamptz);
create table kyc_ledger_test.evidence(
 provider text not null check(provider='SYNTHETIC_TEST_ONLY'),
 evidence_id uuid not null, challenge_id uuid not null unique references kyc_ledger_test.challenges,
 primary key(provider,evidence_id));
\ir ledger.sql
\ir integration.sql
reset role;
revoke create on database postgres from owner195;
commit;
