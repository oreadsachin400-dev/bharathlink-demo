-- Synthetic rollback fixture only. Not a deployable authorization endpoint. Signature and live authority must be checked before consumption in the same transaction.
begin;
create schema bl_call_replay_review;
revoke all on schema bl_call_replay_review from public,anon,authenticated,service_role;
create table bl_call_replay_review.used_nonce(nonce uuid primary key, call_id uuid not null unique, consumed_at timestamptz not null default clock_timestamp());
alter table bl_call_replay_review.used_nonce enable row level security;
revoke all on bl_call_replay_review.used_nonce from public,anon,authenticated,service_role;
create function bl_call_replay_review.consume(p_nonce uuid,p_call uuid,p_expiry timestamptz) returns boolean language plpgsql security invoker set search_path='' as $$
declare n integer;
begin
 if p_nonce is null or p_call is null or p_expiry is null or p_expiry<=clock_timestamp() or p_expiry>clock_timestamp()+interval '60 seconds' then return false; end if;
 insert into bl_call_replay_review.used_nonce(nonce,call_id) values(p_nonce,p_call) on conflict do nothing;
 get diagnostics n=row_count;
 return n=1;
end $$;
revoke all on function bl_call_replay_review.consume(uuid,uuid,timestamptz) from public,anon,authenticated,service_role;
select bl_call_replay_review.consume('00000000-0000-0000-0000-000000000001','00000000-0000-0000-0000-000000000002',clock_timestamp()+interval '30 seconds') as first_accept;
select not bl_call_replay_review.consume('00000000-0000-0000-0000-000000000001','00000000-0000-0000-0000-000000000003',clock_timestamp()+interval '30 seconds') as nonce_replay_blocked;
select not bl_call_replay_review.consume('00000000-0000-0000-0000-000000000004','00000000-0000-0000-0000-000000000002',clock_timestamp()+interval '30 seconds') as call_replay_blocked;
select not bl_call_replay_review.consume('00000000-0000-0000-0000-000000000005','00000000-0000-0000-0000-000000000006',clock_timestamp()-interval '1 second') as expired_blocked;
do $$ begin if (select count(*) from bl_call_replay_review.used_nonce)<>1 or has_function_privilege('authenticated','bl_call_replay_review.consume(uuid,uuid,timestamptz)','execute') or has_function_privilege('anon','bl_call_replay_review.consume(uuid,uuid,timestamptz)','execute') or has_function_privilege('service_role','bl_call_replay_review.consume(uuid,uuid,timestamptz)','execute') then raise exception 'fixture failed'; end if; end $$;
rollback;