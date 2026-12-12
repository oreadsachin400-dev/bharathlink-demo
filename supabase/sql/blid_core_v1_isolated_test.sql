-- BLID Core V1: isolated synthetic TEST foundation only.
-- No existing application tables, auth users, or provider records are touched.
-- Never use real Aadhaar, mobile, bank, or KYC identifiers in this schema.
create schema blid_core_v1_test;
revoke all on schema blid_core_v1_test from public, anon, authenticated, service_role;
create table blid_core_v1_test.identities (
  blid uuid primary key default pg_catalog.gen_random_uuid(),
  synthetic_subject uuid not null unique,
  issued_at timestamptz not null default pg_catalog.clock_timestamp()
);
alter table blid_core_v1_test.identities enable row level security;
revoke all on table blid_core_v1_test.identities from public, anon, authenticated, service_role;
create function blid_core_v1_test.prevent_identity_mutation()
returns trigger language plpgsql security invoker set search_path = '' as $$
begin
  raise exception 'TEST permanent identity cannot be updated or deleted';
end;
$$;
create trigger protect_permanent_identity
before update or delete on blid_core_v1_test.identities
for each row execute function blid_core_v1_test.prevent_identity_mutation();
create trigger protect_permanent_identity_truncate
before truncate on blid_core_v1_test.identities
for each statement execute function blid_core_v1_test.prevent_identity_mutation();
-- Privileged test harness only. Decision is synthetic, not genuine KYC evidence.
-- An eventual trusted provider must resolve the same human across providers,
-- verify evidence, prevent replay and enforce recovery. No such integration here.
create function blid_core_v1_test.register_synthetic(p_decision text, p_synthetic_subject uuid)
returns jsonb language plpgsql security invoker set search_path = '' as $$
declare v_blid uuid;
begin
  if p_decision is null or p_decision not in ('NO_MATCH','EXACT_MATCH','POSSIBLE_MATCH','UNKNOWN','UNAVAILABLE') then
    raise exception 'Invalid registration outcome';
  end if;
  if p_decision = 'POSSIBLE_MATCH' then
    return pg_catalog.jsonb_build_object('outcome','POSSIBLE_MATCH','action','HUMAN_REVIEW');
  elsif p_decision in ('UNKNOWN','UNAVAILABLE') then
    return pg_catalog.jsonb_build_object('outcome',p_decision,'action','PENDING');
  elsif p_decision = 'EXACT_MATCH' then
    return pg_catalog.jsonb_build_object('outcome','EXACT_MATCH','action','SECURE_RECOVERY_REQUIRED');
  end if;
  if p_synthetic_subject is null then
    raise exception 'Synthetic subject required for NO_MATCH';
  end if;
  insert into blid_core_v1_test.identities(synthetic_subject)
    values (p_synthetic_subject)
    on conflict (synthetic_subject) do nothing returning blid into v_blid;
  if v_blid is null then
    return pg_catalog.jsonb_build_object('outcome','EXACT_MATCH','action','SECURE_RECOVERY_REQUIRED');
  end if;
  return pg_catalog.jsonb_build_object('outcome','NO_MATCH','action','ISSUED_TEST_BLID','blid',v_blid);
end;
$$;
revoke all on all functions in schema blid_core_v1_test from public, anon, authenticated, service_role;
comment on schema blid_core_v1_test is 'Synthetic TEST-only BLID prototype. No application or real identity linkage. Not production approved.';
