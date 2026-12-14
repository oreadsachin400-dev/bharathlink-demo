-- Only fsdusofbpwdrdvgexxyw. Run atomically after BLID V2.
-- A trusted TEST issuer writes the approval and scope together after proof checks.
-- Clients can neither mint approval evidence nor submit a number, account or BLID.
create table blid_core_v1_test.mobile_approval_scope (
  approval_id uuid primary key references blid_core_v1_test.mobile_approvals(id),
  session_id uuid not null
);
alter table blid_core_v1_test.mobile_approval_scope enable row level security;
revoke all on blid_core_v1_test.mobile_approval_scope from public,anon,authenticated,service_role;

create function blid_core_v1_test.my_mobile_action(p_action text,p_reference uuid)
returns jsonb language plpgsql volatile security definer set search_path='' as $$
declare
  denied constant jsonb := '{"environment":"TEST","status":"NOT_AVAILABLE"}';
  v uuid;
  s uuid;
  t timestamptz;
  outcome text;
  a blid_core_v1_test.mobile_approvals%rowtype;
  r blid_core_v1_test.recovery_requests%rowtype;
begin
  v := (blid_core_v1_test.read_my_profile_v2()->>'blid')::uuid;
  if v is null then return denied; end if;
  if p_action='STATUS' and p_reference is null then
    return jsonb_build_object('environment','TEST','status','SYNTHETIC_TEST_ONLY',
      'active_count',(select count(*) from blid_core_v1_test.mobile_bindings
                      where blid=v and unbound_at is null),
      'pending_recovery',(select id from blid_core_v1_test.recovery_requests
        where blid=v and status='PENDING' and expires_at>clock_timestamp()
        order by requested_at desc limit 1));
  end if;
  if p_reference is null or p_action is null or p_action not in
     ('LINK','UNLINK','CHANGE','CANCEL_RECOVERY','COMPLETE_RECOVERY') then return denied; end if;
  -- Same transaction lock as the private primitives. Refuse contention rather than
  -- allowing a queued request to outlive the JWT or evidence.
  if not pg_try_advisory_xact_lock(137921,12026) then return denied; end if;
  s := (auth.jwt()->>'session_id')::uuid;
  perform 1 from auth.sessions where id=s and user_id=auth.uid() for share nowait;
  if not found then return denied; end if;
  perform 1 from auth.refresh_tokens where session_id=s and revoked is false for share nowait;
  if not found then return denied; end if;
  t := clock_timestamp();
  if (auth.jwt()->>'exp')::numeric <= extract(epoch from t)
     or not exists(select 1 from auth.sessions where id=s and (not_after is null or not_after>t))
     or (blid_core_v1_test.read_my_profile_v2()->>'blid')::uuid is distinct from v
    then return denied; end if;
  if p_action in ('LINK','UNLINK','CHANGE') then
    select m.* into a from blid_core_v1_test.mobile_approvals m
      join blid_core_v1_test.mobile_approval_scope scope on scope.approval_id=m.id
      where m.id=p_reference and m.blid=v and m.operation=p_action and scope.session_id=s
        and m.issued_at<=t and m.expires_at>t and m.consumed_at is null for update of m nowait;
    if not found or exists(select 1 from blid_core_v1_test.recovery_requests
        where blid=v and coalesce(finished_at,expires_at)>=a.issued_at) then return denied; end if;
    -- A stale proof must never apply after release and reassignment.
    if exists(select 1 from blid_core_v1_test.mobile_bindings
      where number_token in (a.old_token,a.new_token)
        and (bound_at>=a.issued_at or unbound_at>=a.issued_at)) then return denied; end if;
    outcome := blid_core_v1_test.apply_mobile_approval(a.id);
    if outcome not in ('APPLIED','RECOVERY_REQUIRED') then return denied; end if;
  else
    -- Only the trusted workflow starts a request and records independent proofs.
    select * into r from blid_core_v1_test.recovery_requests
      where id=p_reference and blid=v and status='PENDING' and expires_at>t for update nowait;
    if not found then return denied; end if;
    if p_action='CANCEL_RECOVERY' then
      outcome := blid_core_v1_test.cancel_recovery(r.id);
    else
      if exists(select 1 from blid_core_v1_test.mobile_bindings
         where number_token in (r.old_token,r.new_token)
           and (bound_at>=r.requested_at or unbound_at>=r.requested_at)) then return denied; end if;
      outcome := blid_core_v1_test.complete_recovery(r.id);
      if outcome not in ('BINDING_RECOVERED','SECURITY_HOLD','PERSON_PROOF_REQUIRED',
                         'NUMBER_PROOF_REQUIRED') then return denied; end if;
    end if;
  end if;
  return jsonb_build_object('environment','TEST','status',outcome);
exception when lock_not_available or invalid_text_representation then return denied;
end $$;
revoke all on function blid_core_v1_test.my_mobile_action(text,uuid) from public,anon,authenticated,service_role;
grant execute on function blid_core_v1_test.my_mobile_action(text,uuid) to authenticated;

-- Bind the private reference at creation without granting schema USAGE.
create function public.blid_test_mobile_v1(p_action text,p_reference uuid)
returns jsonb language sql volatile security invoker set search_path=''
return blid_core_v1_test.my_mobile_action(p_action,p_reference);
revoke all on function public.blid_test_mobile_v1(text,uuid) from public,anon,authenticated,service_role;
grant execute on function public.blid_test_mobile_v1(text,uuid) to authenticated;
grant blid_v2_api_owner to postgres with set true;
grant create on schema public to blid_v2_api_owner;
alter function public.blid_test_mobile_v1(text,uuid) owner to blid_v2_api_owner;
revoke create on schema public from blid_v2_api_owner;
revoke blid_v2_api_owner from postgres;
notify pgrst, 'reload schema';
