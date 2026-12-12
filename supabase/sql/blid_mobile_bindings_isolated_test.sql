-- Synthetic TEST only. UUID tokens stand for numbers; never enter real phone data.
-- Privileged harness creates approval rows; no OTP, SIM, KYC or live auth integration.
create table blid_core_v1_test.mobile_bindings (
 id uuid primary key default gen_random_uuid(),
 blid uuid not null references blid_core_v1_test.identities(blid),
 number_token uuid not null,
 bound_at timestamptz not null default clock_timestamp(),
 unbound_at timestamptz,
 check (unbound_at is null or unbound_at >= bound_at)
);
create unique index mobile_one_active_owner on blid_core_v1_test.mobile_bindings(number_token) where unbound_at is null;
create table blid_core_v1_test.mobile_approvals (
 id uuid primary key default gen_random_uuid(),
 blid uuid not null references blid_core_v1_test.identities(blid),
 operation text not null check(operation in ('LINK','UNLINK','CHANGE')),
 old_token uuid,
 new_token uuid,
 account_evidence uuid not null,
 number_control_evidence uuid,
 issued_at timestamptz not null default clock_timestamp(),
 expires_at timestamptz not null,
 consumed_at timestamptz,
 check(expires_at > issued_at and expires_at <= issued_at + interval '5 minutes'),
 check(number_control_evidence is null or number_control_evidence <> account_evidence),
 check((operation='LINK' and old_token is null and new_token is not null and number_control_evidence is not null)
 or (operation='UNLINK' and old_token is not null and new_token is null and number_control_evidence is null)
 or (operation='CHANGE' and old_token is not null and new_token is not null and old_token<>new_token and number_control_evidence is not null)),
 unique(account_evidence), unique(number_control_evidence)
);
create table blid_core_v1_test.mobile_event_outbox (
 id uuid primary key default gen_random_uuid(),
 approval_id uuid not null unique references blid_core_v1_test.mobile_approvals(id),
 blid uuid not null references blid_core_v1_test.identities(blid),
 operation text not null check(operation in ('LINK','UNLINK','CHANGE')),
 created_at timestamptz not null default clock_timestamp()
);
alter table blid_core_v1_test.mobile_bindings enable row level security;
alter table blid_core_v1_test.mobile_approvals enable row level security;
alter table blid_core_v1_test.mobile_event_outbox enable row level security;
revoke all on blid_core_v1_test.mobile_bindings,blid_core_v1_test.mobile_approvals,blid_core_v1_test.mobile_event_outbox from public,anon,authenticated,service_role;
create function blid_core_v1_test.apply_mobile_approval(p_approval uuid)
returns text language plpgsql security invoker set search_path='' as $$
declare a blid_core_v1_test.mobile_approvals%rowtype; old_id uuid;
begin
 -- Serialize synthetic operations. Production requires scalable lock strategy.
 perform pg_catalog.pg_advisory_xact_lock(137921,12026);
 select * into a from blid_core_v1_test.mobile_approvals where id=p_approval for update;
 if not found or a.consumed_at is not null or a.expires_at <= pg_catalog.clock_timestamp() then
   return 'APPROVAL_INVALID';
 end if;
 if a.old_token is not null then
   select id into old_id from blid_core_v1_test.mobile_bindings
     where blid=a.blid and number_token=a.old_token and unbound_at is null;
   if not found then return 'OLD_BINDING_NOT_OWNED'; end if;
 end if;
 if a.new_token is not null and exists(select 1 from blid_core_v1_test.mobile_bindings where number_token=a.new_token and unbound_at is null) then
   return 'NUMBER_ALREADY_BOUND';
 end if;
 if a.operation='UNLINK' and (select count(*) from blid_core_v1_test.mobile_bindings where blid=a.blid and unbound_at is null)<=1 then
   return 'RECOVERY_REQUIRED';
 end if;
 -- Binding updates, consumption, and notification intent share one transaction.
 if old_id is not null then
   update blid_core_v1_test.mobile_bindings set unbound_at=pg_catalog.clock_timestamp() where id=old_id;
 end if;
 if a.new_token is not null then
   insert into blid_core_v1_test.mobile_bindings(blid,number_token) values(a.blid,a.new_token);
 end if;
 update blid_core_v1_test.mobile_approvals set consumed_at=pg_catalog.clock_timestamp() where id=a.id;
 insert into blid_core_v1_test.mobile_event_outbox(approval_id,blid,operation) values(a.id,a.blid,a.operation);
 return 'APPLIED';
end;
$$;
revoke all on function blid_core_v1_test.apply_mobile_approval(uuid) from public,anon,authenticated,service_role;
comment on table blid_core_v1_test.mobile_event_outbox is 'Synthetic notification intent only; no notification worker or delivery.';
