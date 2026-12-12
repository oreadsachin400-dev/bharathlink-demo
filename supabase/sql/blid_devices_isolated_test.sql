-- Synthetic TEST only: no live authentication, device keys, SIM or messaging integration.
create table blid_core_v1_test.identity_devices (
 device_token uuid primary key,
 blid uuid not null references blid_core_v1_test.identities(blid),
 registered_at timestamptz not null default clock_timestamp(),
 revoked_at timestamptz,
 check(revoked_at is null or revoked_at>=registered_at)
);
create table blid_core_v1_test.device_approvals (
 id uuid primary key default gen_random_uuid(),
 blid uuid not null references blid_core_v1_test.identities(blid),
 device_token uuid not null,
 operation text not null check(operation in ('BOOTSTRAP','LINK','RECOVER','REVOKE')),
 approver_token uuid references blid_core_v1_test.identity_devices(device_token),
 account_evidence uuid not null unique,
 possession_evidence uuid unique,
 issued_at timestamptz not null default clock_timestamp(),
 expires_at timestamptz not null,
 consumed_at timestamptz,
 check(expires_at>issued_at and expires_at<=issued_at+interval '5 minutes'),
 check(possession_evidence is null or possession_evidence<>account_evidence),
 check((operation='LINK' and approver_token is not null and approver_token<>device_token and possession_evidence is not null)
 or (operation in ('BOOTSTRAP','RECOVER') and approver_token is null and possession_evidence is not null)
 or (operation='REVOKE' and approver_token is not null and possession_evidence is null))
);
create table blid_core_v1_test.device_events (
 approval_id uuid primary key references blid_core_v1_test.device_approvals(id),
 blid uuid not null references blid_core_v1_test.identities(blid),
 device_token uuid not null references blid_core_v1_test.identity_devices(device_token),
 event_type text not null check(event_type in ('REGISTERED','REVOKED')),
 created_at timestamptz not null default clock_timestamp()
);
alter table blid_core_v1_test.identity_devices enable row level security;
alter table blid_core_v1_test.device_approvals enable row level security;
alter table blid_core_v1_test.device_events enable row level security;
revoke all on blid_core_v1_test.identity_devices,blid_core_v1_test.device_approvals,blid_core_v1_test.device_events from public,anon,authenticated,service_role;
create function blid_core_v1_test.device_is_active(p_blid uuid,p_device uuid)
returns boolean language sql stable security invoker set search_path='' as $$
 select exists(select 1 from blid_core_v1_test.identity_devices where blid=p_blid and device_token=p_device and revoked_at is null);
$$;
create function blid_core_v1_test.apply_device_approval(p_approval uuid)
returns text language plpgsql security invoker set search_path='' as $$
declare a blid_core_v1_test.device_approvals%rowtype; t timestamptz;
begin
 perform pg_catalog.pg_advisory_xact_lock(137921,12026);
 t:=pg_catalog.clock_timestamp();
 select * into a from blid_core_v1_test.device_approvals where id=p_approval for update;
 if not found or a.consumed_at is not null or a.issued_at>t or a.expires_at<=t then return 'APPROVAL_INVALID'; end if;
 -- No reuse of a token across the two evidence categories, even across operations.
 if exists(select 1 from blid_core_v1_test.device_approvals d where d.id<>a.id and (d.account_evidence=a.possession_evidence or d.possession_evidence=a.account_evidence)) then return 'EVIDENCE_REUSED'; end if;
 if a.approver_token is not null and not blid_core_v1_test.device_is_active(a.blid,a.approver_token) then return 'APPROVER_INACTIVE_OR_WRONG_OWNER'; end if;
 if a.operation='REVOKE' then
   if not blid_core_v1_test.device_is_active(a.blid,a.device_token) then return 'TARGET_INACTIVE_OR_WRONG_OWNER'; end if;
   update blid_core_v1_test.identity_devices set revoked_at=t where device_token=a.device_token and blid=a.blid;
   update blid_core_v1_test.device_approvals set consumed_at=t where id<>a.id and consumed_at is null and (approver_token=a.device_token or device_token=a.device_token);
   -- Synthetic fixture approvals only. Mobile approvals lack device binding;
   -- conservatively retire all outstanding approvals for this identity.
   update blid_core_v1_test.mobile_approvals set consumed_at=t where blid=a.blid and consumed_at is null;
   insert into blid_core_v1_test.device_events(approval_id,blid,device_token,event_type) values(a.id,a.blid,a.device_token,'REVOKED');
 else
   if exists(select 1 from blid_core_v1_test.identity_devices where device_token=a.device_token) then return 'DEVICE_TOKEN_ALREADY_USED'; end if;
   if a.operation='BOOTSTRAP' and exists(select 1 from blid_core_v1_test.identity_devices where blid=a.blid) then return 'BOOTSTRAP_ALREADY_USED'; end if;
   if a.operation='RECOVER' and (not exists(select 1 from blid_core_v1_test.identity_devices where blid=a.blid) or exists(select 1 from blid_core_v1_test.identity_devices where blid=a.blid and revoked_at is null)) then return 'RECOVERY_NOT_ELIGIBLE'; end if;
   -- BOOTSTRAP and RECOVER require independently approved synthetic identity evidence
   -- supplied only by privileged test harness. No real provider or cryptographic proof.
   insert into blid_core_v1_test.identity_devices(device_token,blid,registered_at) values(a.device_token,a.blid,t);
   insert into blid_core_v1_test.device_events(approval_id,blid,device_token,event_type) values(a.id,a.blid,a.device_token,'REGISTERED');
 end if;
 update blid_core_v1_test.device_approvals set consumed_at=t where id=a.id;
 return case when a.operation='REVOKE' then 'DEVICE_REVOKED' else 'DEVICE_REGISTERED' end;
end; $$;
revoke all on function blid_core_v1_test.device_is_active(uuid,uuid),blid_core_v1_test.apply_device_approval(uuid) from public,anon,authenticated,service_role;
comment on table blid_core_v1_test.device_approvals is 'Privileged synthetic fixtures only. UUIDs are NOT cryptographic proof. No live authentication or E2EE authorisation.';
comment on table blid_core_v1_test.device_events is 'Synthetic audit/notification intent only; no delivery.';
