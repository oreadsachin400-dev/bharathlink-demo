-- TEST only: read-only recovery readiness. No recovery or trust grants.
create function blid_app_gate_v1.recovery_readiness()
returns jsonb language plpgsql stable security definer set search_path='' as $f$
declare u uuid:=auth.uid(); devices integer; signers integer; channels integer;
begin
 if not blid_app_gate_v1.session_valid() then raise exception 'SESSION_REQUIRED'; end if;
 select count(*) into devices from public.messaging_devices where user_id=u and revoked_at is null;
 select count(*) into signers from public.messaging_device_signing_keys k join public.messaging_devices d on d.id=k.device_id and d.user_id=k.user_id
 where k.user_id=u and k.revoked_at is null and k.verified_at is not null and d.revoked_at is null and k.verification_method in ('trusted_device_signature','audited_recovery');
 select count(*) into channels from public.bharathlink_recovery_accounts where user_id=u and verified_at is not null and status='verified';
 return jsonb_build_object('environment','TEST','recoveryEnabled',false,'recoveryState','SECURITY_HOLD','activeDevices',devices,'verifiedSigningDevices',signers,'verifiedRecoveryChannelRecords',channels,'independentVerificationAvailable',false,'phoneOtpSufficient',false,'keyReplacementAllowed',false,'historicalMessageRecoveryGuaranteed',false);
end $f$;
revoke all on function blid_app_gate_v1.recovery_readiness() from public,anon,authenticated,service_role;
grant execute on function blid_app_gate_v1.recovery_readiness() to authenticated;
create function public.get_my_recovery_readiness_v1()
returns jsonb language sql stable security invoker set search_path='' as $f$
 select blid_app_gate_v1.recovery_readiness();
$f$;
revoke all on function public.get_my_recovery_readiness_v1() from public,anon,authenticated,service_role;
grant execute on function public.get_my_recovery_readiness_v1() to authenticated;