-- Synthetic TEST-only lost-number recovery. Privileged harness; no real KYC/OTP/auth.
-- Recovery updates a mobile binding, not a login session or E2EE key.
create table blid_core_v1_test.recovery_requests (
 id uuid primary key default pg_catalog.gen_random_uuid(),
 blid uuid not null references blid_core_v1_test.identities(blid),
 old_token uuid not null, new_token uuid not null,
 requested_at timestamptz not null default pg_catalog.clock_timestamp(),
 expires_at timestamptz not null,
 status text not null default 'PENDING' check(status in ('PENDING','CANCELLED','COMPLETED')),
 finished_at timestamptz,
 check(old_token<>new_token),
 check(expires_at=requested_at+interval '72 hours'),
 check((status='PENDING' and finished_at is null) or (status<>'PENDING' and finished_at is not null))
);
create table blid_core_v1_test.recovery_evidence (
 id uuid primary key,
 request_id uuid not null references blid_core_v1_test.recovery_requests(id),
 kind text not null check(kind in ('INDEPENDENT_PERSON_MATCH','NEW_NUMBER_CONTROL')),
 blid uuid not null references blid_core_v1_test.identities(blid),
 number_token uuid,
 verified_at timestamptz not null,
 unique(request_id,kind),
 check((kind='INDEPENDENT_PERSON_MATCH' and number_token is null) or (kind='NEW_NUMBER_CONTROL' and number_token is not null))
);
create table blid_core_v1_test.recovery_events (
 request_id uuid not null references blid_core_v1_test.recovery_requests(id),
 event_type text not null check(event_type in ('REQUESTED','CANCELLED','COMPLETED')),
 created_at timestamptz not null default pg_catalog.clock_timestamp(),
 primary key(request_id,event_type)
);
alter table blid_core_v1_test.recovery_requests enable row level security;
alter table blid_core_v1_test.recovery_evidence enable row level security;
alter table blid_core_v1_test.recovery_events enable row level security;
revoke all on blid_core_v1_test.recovery_requests,blid_core_v1_test.recovery_evidence,blid_core_v1_test.recovery_events from public,anon,authenticated,service_role;
create function blid_core_v1_test.begin_recovery(p_blid uuid,p_old uuid,p_new uuid)
returns uuid language plpgsql security invoker set search_path='' as $$
declare t timestamptz; rid uuid;
begin
 perform pg_catalog.pg_advisory_xact_lock(137921,12026);
 t:=pg_catalog.clock_timestamp();
 if p_old is null or p_new is null or p_old=p_new then return null; end if;
 if not exists(select 1 from blid_core_v1_test.mobile_bindings where blid=p_blid and number_token=p_old and unbound_at is null) then return null; end if;
 if exists(select 1 from blid_core_v1_test.mobile_bindings where number_token=p_new and unbound_at is null) then return null; end if;
 if exists(select 1 from blid_core_v1_test.recovery_requests where blid=p_blid and status='PENDING' and expires_at>t) then return null; end if;
 insert into blid_core_v1_test.recovery_requests(blid,old_token,new_token,requested_at,expires_at) values(p_blid,p_old,p_new,t,t+interval '72 hours') returning id into rid;
 insert into blid_core_v1_test.recovery_events(request_id,event_type) values(rid,'REQUESTED');
 return rid;
end; $$;
create function blid_core_v1_test.cancel_recovery(p_request uuid)
returns text language plpgsql security invoker set search_path='' as $$
begin
 perform pg_catalog.pg_advisory_xact_lock(137921,12026);
 update blid_core_v1_test.recovery_requests set status='CANCELLED',finished_at=pg_catalog.clock_timestamp()
 where id=p_request and status='PENDING';
 if not found then return 'REQUEST_INVALID'; end if;
 insert into blid_core_v1_test.recovery_events(request_id,event_type) values(p_request,'CANCELLED');
 return 'CANCELLED';
end; $$;
create function blid_core_v1_test.complete_recovery(p_request uuid)
returns text language plpgsql security invoker set search_path='' as $$
declare r blid_core_v1_test.recovery_requests%rowtype;
 person_proof blid_core_v1_test.recovery_evidence%rowtype;
 number_proof blid_core_v1_test.recovery_evidence%rowtype;
 t timestamptz; old_id uuid;
begin
 perform pg_catalog.pg_advisory_xact_lock(137921,12026);
 t:=pg_catalog.clock_timestamp();
 select * into r from blid_core_v1_test.recovery_requests where id=p_request for update;
 if not found or r.status<>'PENDING' or r.expires_at<=t then return 'REQUEST_INVALID'; end if;
 select * into person_proof from blid_core_v1_test.recovery_evidence where request_id=r.id and kind='INDEPENDENT_PERSON_MATCH';
 if not found or person_proof.blid<>r.blid or person_proof.verified_at<r.requested_at or person_proof.verified_at>t then return 'PERSON_PROOF_REQUIRED'; end if;
 if person_proof.verified_at+interval '24 hours'>t then return 'SECURITY_HOLD'; end if;
 select * into number_proof from blid_core_v1_test.recovery_evidence where request_id=r.id and kind='NEW_NUMBER_CONTROL';
 if not found or number_proof.blid<>r.blid or number_proof.number_token<>r.new_token or number_proof.verified_at<r.requested_at or number_proof.verified_at>t or number_proof.verified_at+interval '5 minutes'<=t then return 'NUMBER_PROOF_REQUIRED'; end if;
 select id into old_id from blid_core_v1_test.mobile_bindings where blid=r.blid and number_token=r.old_token and unbound_at is null;
 if not found then return 'OLD_BINDING_NOT_OWNED'; end if;
 if exists(select 1 from blid_core_v1_test.mobile_bindings where number_token=r.new_token and unbound_at is null) then return 'NUMBER_ALREADY_BOUND'; end if;
 update blid_core_v1_test.mobile_bindings set unbound_at=t where id=old_id;
 insert into blid_core_v1_test.mobile_bindings(blid,number_token) values(r.blid,r.new_token);
 -- Retire all outstanding approvals for this identity; privileged test harness only.
 update blid_core_v1_test.mobile_approvals set consumed_at=t where blid=r.blid and consumed_at is null;
 update blid_core_v1_test.recovery_requests set status='COMPLETED',finished_at=t where id=r.id;
 insert into blid_core_v1_test.recovery_events(request_id,event_type) values(r.id,'COMPLETED');
 return 'BINDING_RECOVERED';
end; $$;
revoke all on function blid_core_v1_test.begin_recovery(uuid,uuid,uuid),blid_core_v1_test.cancel_recovery(uuid),blid_core_v1_test.complete_recovery(uuid) from public,anon,authenticated,service_role;
comment on table blid_core_v1_test.recovery_evidence is 'Privileged synthetic proof fixtures only. No actual cryptographic or provider verification; not an API.';
comment on table blid_core_v1_test.recovery_events is 'Notification intent only. No dispatch or real session/key recovery.';
