-- Synthetic TEST-only attachment of existing account/service aliases to one BLID.
-- Never pass real account IDs, email addresses, numbers, or device credentials.
create table blid_core_v1_test.service_bindings (
 blid uuid primary key references blid_core_v1_test.identities(blid),
 account_token uuid not null unique,
 calling_token uuid not null unique,
 messaging_token uuid not null unique,
 mail_token uuid not null unique,
 attached_at timestamptz not null default pg_catalog.clock_timestamp(),
 check(account_token<>calling_token and account_token<>messaging_token and account_token<>mail_token and calling_token<>messaging_token and calling_token<>mail_token and messaging_token<>mail_token)
);
create table blid_core_v1_test.service_approvals (
 id uuid primary key default pg_catalog.gen_random_uuid(),
 blid uuid not null references blid_core_v1_test.identities(blid),
 device_token uuid not null references blid_core_v1_test.identity_devices(device_token),
 account_token uuid not null,
 calling_token uuid not null,
 messaging_token uuid not null,
 mail_token uuid not null,
 independent_evidence uuid not null unique,
 issued_at timestamptz not null default pg_catalog.clock_timestamp(),
 expires_at timestamptz not null,
 consumed_at timestamptz,
 check(expires_at>issued_at and expires_at<=issued_at+interval '5 minutes'),
 check(account_token<>calling_token and account_token<>messaging_token and account_token<>mail_token and calling_token<>messaging_token and calling_token<>mail_token and messaging_token<>mail_token)
);
create table blid_core_v1_test.service_events (
 approval_id uuid primary key references blid_core_v1_test.service_approvals(id),
 blid uuid not null references blid_core_v1_test.identities(blid),
 created_at timestamptz not null default pg_catalog.clock_timestamp()
);
alter table blid_core_v1_test.service_bindings enable row level security;
alter table blid_core_v1_test.service_approvals enable row level security;
alter table blid_core_v1_test.service_events enable row level security;
revoke all on blid_core_v1_test.service_bindings,blid_core_v1_test.service_approvals,blid_core_v1_test.service_events from public,anon,authenticated,service_role;
create trigger protect_service_bindings before update or delete on blid_core_v1_test.service_bindings for each row execute function blid_core_v1_test.prevent_identity_mutation();
create trigger protect_service_bindings_truncate before truncate on blid_core_v1_test.service_bindings for each statement execute function blid_core_v1_test.prevent_identity_mutation();
create function blid_core_v1_test.attach_services(p_approval uuid)
returns text language plpgsql security invoker set search_path='' as $$
declare a blid_core_v1_test.service_approvals%rowtype; t timestamptz;
begin
 perform pg_catalog.pg_advisory_xact_lock(137921,12026);
 t:=pg_catalog.clock_timestamp();
 select * into a from blid_core_v1_test.service_approvals where id=p_approval for update;
 if not found or a.consumed_at is not null or a.issued_at>t or a.expires_at<=t then return 'APPROVAL_INVALID'; end if;
 if not blid_core_v1_test.device_is_active(a.blid,a.device_token) then return 'DEVICE_NOT_AUTHORISED'; end if;
 if exists(select 1 from blid_core_v1_test.service_bindings where blid=a.blid) then return 'ALREADY_LINKED'; end if;
 -- No alias can belong to another identity, even in a different namespace.
 if exists(select 1 from blid_core_v1_test.service_bindings b where array[b.account_token,b.calling_token,b.messaging_token,b.mail_token] && array[a.account_token,a.calling_token,a.messaging_token,a.mail_token]) then return 'ALIAS_ALREADY_LINKED'; end if;
 insert into blid_core_v1_test.service_bindings(blid,account_token,calling_token,messaging_token,mail_token) values(a.blid,a.account_token,a.calling_token,a.messaging_token,a.mail_token);
 update blid_core_v1_test.service_approvals set consumed_at=t where id=a.id;
 insert into blid_core_v1_test.service_events(approval_id,blid) values(a.id,a.blid);
 return 'SERVICES_LINKED';
end; $$;
-- A private mock read gate. UUID arguments are fixture identifiers, NOT real authentication.
create function blid_core_v1_test.get_service_context(p_account uuid,p_device uuid,p_service text)
returns jsonb language plpgsql volatile security invoker set search_path='' as $$
declare b blid_core_v1_test.service_bindings%rowtype; alias_token uuid;
begin
 perform pg_catalog.pg_advisory_xact_lock(137921,12026);
 select * into b from blid_core_v1_test.service_bindings where account_token=p_account;
 if not found or not blid_core_v1_test.device_is_active(b.blid,p_device) then return null; end if;
 alias_token:=case p_service when 'CALLING' then b.calling_token when 'MESSAGING' then b.messaging_token when 'BHARATHMAIL' then b.mail_token else null end;
 if alias_token is null then return null; end if;
 return pg_catalog.jsonb_build_object('blid',b.blid,'service',p_service,'alias_token',alias_token,'assurance','SYNTHETIC_DEMO_ONLY','person_verified',false,'source_authenticated',false,'organisation_verified',false);
end; $$;
revoke all on function blid_core_v1_test.attach_services(uuid),blid_core_v1_test.get_service_context(uuid,uuid,text) from public,anon,authenticated,service_role;
comment on table blid_core_v1_test.service_bindings is 'Immutable synthetic account and service links. No existing account or service rows are changed.';
comment on table blid_core_v1_test.service_approvals is 'Privileged synthetic ownership evidence only. Real provider/session/key validation absent.';
comment on function blid_core_v1_test.get_service_context(uuid,uuid,text) is 'Private fixture ownership check only; no live login, call origin authentication, E2EE or mail transport.';
