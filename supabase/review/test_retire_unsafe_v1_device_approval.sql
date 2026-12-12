-- TEST only: fail closed until request-bound dual-key possession and independent trust are reviewed.
create or replace function public.bl20_commit_device_approval(p_user_id uuid,p_request_id uuid,p_approver_device_id uuid,p_payload_digest text,p_signing_key_digest text)
returns jsonb language plpgsql security invoker set search_path='' as $f$
begin
 raise exception 'DEVICE_APPROVAL_SECURITY_HOLD' using errcode='42501';
end $f$;
revoke all on function public.bl20_commit_device_approval(uuid,uuid,uuid,text,text) from public,anon,authenticated,service_role;
revoke all on function public.bl20_device_approval_context(uuid,uuid,uuid) from public,anon,authenticated,service_role;
comment on function public.bl20_commit_device_approval(uuid,uuid,uuid,text,text) is 'TEST V1 retired: no trust grants. Replacement requires independently reviewed request-bound dual-key proof and recovery.';
