-- New synthetic cluster only. No hosted migration.
begin;
do $$begin
 if current_user <> 'fixture_admin' or current_setting('listen_addresses') <> ''
 or current_database() <> 'postgres' then raise exception 'disposable cluster required'; end if;
end$$;
revoke all on database postgres from public;
revoke all on schema public from public;
create role lab_owner nologin;
create role lab_verifier login;
create role lab_client login;
grant connect on database postgres to lab_client, lab_verifier;
create schema vault authorization lab_owner;
create schema rpc authorization lab_owner;
set local role lab_owner;
alter default privileges revoke execute on functions from public;
create table vault.guard(id int primary key check(id=1), generation bigint not null);
insert into vault.guard values(1,0);
create table vault.accounts(uid uuid primary key, held boolean not null default true);
create function vault.public_point(j jsonb) returns text language sql immutable strict
set search_path='' as $$
 select case when j->>'kty'='EC' and j->>'crv'='P-256'
  and j->>'x' ~ '^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$'
  and j->>'y' ~ '^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$'
  and not j ? 'd' then (j->>'x')||(j->>'y') end
$$;
create table vault.devices(
 did uuid primary key, uid uuid not null references vault.accounts,
 enc jsonb unique not null, signer jsonb unique not null,
 state text not null check(state in ('root','pending','legacy','approved','revoked')),
 approved_by uuid references vault.devices,
 check((state <> 'approved') or (approved_by is not null and approved_by<>did)),
 check(vault.public_point(enc) is not null and vault.public_point(signer) is not null
       and vault.public_point(enc)<>vault.public_point(signer)),
 unique(did,uid)
);
-- Reject re-use even with different JWK metadata or a revoked row.
create unique index unique_ecdh on vault.devices(vault.public_point(enc));
create unique index unique_signer on vault.devices(vault.public_point(signer));
create table vault.sessions(
 sid uuid primary key, secret bytea unique not null, uid uuid not null, did uuid not null,
 expires timestamptz not null, active boolean not null,
 foreign key(did,uid) references vault.devices(did,uid)
);
create table vault.members(
 cid uuid, uid uuid references vault.accounts, incarnation uuid not null default gen_random_uuid(),
 primary key(cid,uid), unique(incarnation)
);
create table vault.challenges(
 nonce uuid primary key default gen_random_uuid(), sid uuid not null references vault.sessions,
 digest bytea not null, deadline timestamptz not null, spent boolean not null default false
);
create table vault.messages(
 mid uuid primary key default gen_random_uuid(), cid uuid not null, sender uuid not null,
 did uuid not null, client_id uuid not null, sent timestamptz not null default clock_timestamp(),
 body text not null, iv text not null, unique(sender,client_id),
 foreign key(did,sender) references vault.devices(did,uid)
);
create table vault.delivery(
 mid uuid references vault.messages, did uuid references vault.devices,
 incarnation uuid not null, envelope jsonb not null, primary key(mid,did)
);
create table vault.blobs(
 hash bytea primary key, mid uuid not null unique references vault.messages, cipher bytea not null
);
do $$declare t text;
begin
 foreach t in array array['guard','accounts','devices','sessions','members','challenges','messages','delivery','blobs'] loop
  execute format('alter table vault.%I enable row level security',t);
  execute format('alter table vault.%I force row level security',t);
  execute format('create policy internal on vault.%I to lab_owner using(true) with check(true)',t);
 end loop;
end$$;
-- One serialization point for this small lab. Any authority change invalidates old rosters.
create function vault.bump() returns trigger language plpgsql set search_path='' as $$
begin
 update vault.guard set generation=generation+1 where id=1;
 return null;
end$$;
do $$declare t text;
begin
 foreach t in array array['accounts','sessions','devices','members'] loop
  execute format('create trigger serialize before insert or update or delete on vault.%I for each statement execute function vault.bump()',t);
 end loop;
end$$;
create function vault.reject_cross_use() returns trigger language plpgsql set search_path='' as $$
begin
 if exists(select from vault.devices where vault.public_point(enc)=vault.public_point(new.signer)
  or vault.public_point(signer)=vault.public_point(new.enc)) then raise exception 'key role mismatch'; end if;
 return new;
end$$;
create trigger key_roles before insert on vault.devices for each row execute function vault.reject_cross_use();
create function vault.freeze_device() returns trigger language plpgsql set search_path='' as $$
begin
 if tg_op='DELETE' or old.state='revoked' or
    (new.uid,new.did,new.enc,new.signer) is distinct from (old.uid,old.did,old.enc,old.signer)
    or (new.state<>'revoked' and not(old.state='pending' and new.state='approved')) then
  raise exception 'immutable device';
 end if;
 return new;
end$$;
create trigger immutable_device before update or delete on vault.devices for each row execute function vault.freeze_device();

create function vault.authenticate(bearer text) returns vault.sessions language plpgsql set search_path='' as $$
declare s vault.sessions;
begin
 if current_setting('transaction_isolation')<>'read committed' then raise exception 'isolation'; end if;
 perform 1 from vault.guard where id=1 for update;
 if not found then raise exception 'denied'; end if;
 select x.* into s from vault.sessions x join vault.accounts a using(uid)
 join vault.devices d using(uid,did)
 where x.secret=sha256(convert_to(bearer,'UTF8')) and x.active and x.expires>clock_timestamp()
 and not a.held and d.state in ('root','approved');
 if not found then raise exception 'denied'; end if;
 return s;
end$$;

create function rpc.issue(bearer text, req jsonb) returns jsonb
language plpgsql security definer set search_path='' as $$
declare s vault.sessions; d vault.devices; ch vault.challenges;
begin
 s:=vault.authenticate(bearer);
 select * into strict d from vault.devices where did=s.did;
 insert into vault.challenges(sid,digest,deadline)
 values(s.sid,sha256(convert_to(req::text,'UTF8')),clock_timestamp()+interval '45 seconds')
 returning * into ch;
 return jsonb_build_object('nonce',ch.nonce,'sid',s.sid,'uid',s.uid,'did',s.did,
 'expires',ch.deadline,'digest',encode(ch.digest,'hex'),'enc',d.enc,'signer',d.signer);
end$$;

create function vault.directory(room uuid, actor uuid) returns jsonb
language plpgsql set search_path='' as $$
declare roster jsonb; total int;
begin
 if not exists(select from vault.members where cid=room and uid=actor) then raise exception 'membership'; end if;
 select count(distinct m.uid),jsonb_agg(jsonb_build_object('device_id',d.did,'user_id',m.uid,
 'public_key_jwk',d.enc) order by d.did) into total,roster
 from vault.members m join vault.devices d using(uid) join vault.accounts a using(uid)
 where m.cid=room and not a.held and d.state in ('root','approved');
 if total<2 or total<>(select count(*) from vault.members where cid=room) then raise exception 'incomplete'; end if;
 return jsonb_build_object('devices',roster,'version',(select generation from vault.guard where id=1),'cid',room);
end$$;

-- Only the isolated proof verifier may spend a challenge. No client verification flags.
create function rpc.finish(bearer text, challenge uuid, req jsonb) returns jsonb
language plpgsql security definer set search_path='' as $$
declare s vault.sessions; room uuid; op text:=req->>'op'; directory jsonb; result jsonb;
 p jsonb:=req->'wire'; env jsonb; msg uuid; data bytea; target uuid; deadline_at timestamptz;
begin
 s:=vault.authenticate(bearer);
 update vault.challenges set spent=true where nonce=challenge and sid=s.sid and not spent
 and deadline>clock_timestamp() and digest=sha256(convert_to(req::text,'UTF8'))
 returning deadline into deadline_at;
 if not found then raise exception 'challenge'; end if;
 if op in ('approve','revoke') then
  target:=(req->>'target')::uuid;
  update vault.devices set state=case when op='approve' then 'approved' else 'revoked' end,
    approved_by=case when op='approve' then s.did else approved_by end
  where did=target and uid=s.uid and target<>s.did and enc=req->'enc' and signer=req->'signer'
    and ((op='approve' and state='pending') or (op='revoke' and state in ('pending','approved')));
  if not found then raise exception 'target'; end if;
  result:='true';
 else
  room:=(req->>'cid')::uuid;
  directory:=vault.directory(room,s.uid);
  if op='roster' then result:=directory;
  elsif op='send' then
   if (req-array['op','cid','version','wire','blob'])<>'{}'::jsonb
    or (req->'version') is distinct from (directory->'version')
    or octet_length(p::text)>8000000
    or (p->>'p_sender_device_id')::uuid is distinct from s.did
    or (p->>'p_conversation_id')::uuid is distinct from room
    or (p-array['p_sender_device_id','p_conversation_id','p_client_message_id','p_iv','p_ciphertext','p_envelopes'])<>'{}'::jsonb
    or jsonb_typeof(p->'p_envelopes') is distinct from 'array'
    or jsonb_array_length(p->'p_envelopes')<>jsonb_array_length(directory->'devices')
    or octet_length(decode(p->>'p_iv','base64'))<>12
    or octet_length(decode(p->>'p_ciphertext','base64'))<16 then raise exception 'invalid send'; end if;
   insert into vault.messages(cid,sender,did,client_id,body,iv)
   values(room,s.uid,s.did,(p->>'p_client_message_id')::uuid,p->>'p_ciphertext',p->>'p_iv') returning mid into msg;
   for env in select value from jsonb_array_elements(p->'p_envelopes') loop
    insert into vault.delivery(mid,did,incarnation,envelope)
    select msg,d.did,m.incarnation,env from vault.members m join vault.devices d using(uid)
    where m.cid=room and m.uid=(env->>'recipient_user_id')::uuid and d.did=(env->>'recipient_device_id')::uuid
    and d.state in ('root','approved') and env->>'encryption_version'='2'
    and octet_length(decode(env->>'iv','base64'))=12 and octet_length(decode(env->>'ciphertext','base64'))=48
    and env->'eph_pub'->>'crv'='P-256' and not (env->'eph_pub' ? 'd');
    if not found then raise exception 'recipient'; end if;
   end loop;
   if req ? 'blob' then
    data:=decode(req->>'blob','base64');
    if octet_length(data)<16 then raise exception 'blob'; end if;
    insert into vault.blobs values(sha256(data),msg,data);
   end if;
   result:=to_jsonb(msg);
  elsif op in ('read','attachment') then
   select case when op='attachment' then to_jsonb(encode(b.cipher,'base64')) else
    jsonb_build_object('conversation_id',v.cid,'sender_id',v.sender,'sender_device_id',v.did,
    'client_message_id',v.client_id,'message_id',v.mid,'created_at',v.sent,'sender_public_key_jwk',d.enc,
    'message_ciphertext',v.body,'message_iv',v.iv,'wrap_iv',e.envelope->'iv',
    'wrapped_key',e.envelope->'ciphertext','eph_pub',e.envelope->'eph_pub') end into result
   from vault.messages v join vault.delivery e using(mid) join vault.devices d on d.did=v.did
   join vault.members m on m.cid=v.cid and m.incarnation=e.incarnation
   left join vault.blobs b on b.mid=v.mid
   where v.mid=(req->>'mid')::uuid and v.cid=room and m.uid=s.uid and e.did=s.did;
   if result is null then raise exception 'audience'; end if;
  else raise exception 'operation held';
  end if;
 end if;
 if clock_timestamp()>=least(deadline_at,s.expires) then raise exception 'expired'; end if;
 return result;
end$$;
revoke all on all functions in schema rpc,vault from public;
grant usage on schema rpc to lab_verifier;
grant execute on function rpc.issue(text,jsonb),rpc.finish(text,uuid,jsonb) to lab_verifier;
commit;
