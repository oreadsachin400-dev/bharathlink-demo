-- TEST only. Synthetic rollback checked. No grant of trust.
create schema bl_enrollment_gate_v1;
revoke all on schema bl_enrollment_gate_v1 from public,anon,authenticated,service_role;
grant usage on schema bl_enrollment_gate_v1 to authenticated;
create function bl_enrollment_gate_v1.canonical_public(p jsonb)
returns jsonb language plpgsql immutable security invoker set search_path='' as $f$
declare x numeric:=0; y numeric:=0; xb bytea; yb bytea; i integer;
 prime constant numeric:=115792089210356248762697446949407573530086143415290314195533631308867097853951;
 b constant numeric:=41058363725152142129326129780047268409114441015993725554835256314039467401291;
begin
 if jsonb_typeof(p) is distinct from 'object' or length(p::text)>2048 or p?'d'
 or (p - array['kty','crv','x','y','ext','key_ops']) <> '{}'::jsonb
 or p->>'kty' is distinct from 'EC' or p->>'crv' is distinct from 'P-256'
 or jsonb_typeof(p->'x') is distinct from 'string' or jsonb_typeof(p->'y') is distinct from 'string'
 or p->>'x' !~ '^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$'
 or p->>'y' !~ '^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$'
 then raise exception 'INVALID_PUBLIC_KEY'; end if;
 xb:=decode(translate(p->>'x','-_','+/')||'=','base64');
 yb:=decode(translate(p->>'y','-_','+/')||'=','base64');
 for i in 0..31 loop x:=x*256+get_byte(xb,i); y:=y*256+get_byte(yb,i); end loop;
 if x>=prime or y>=prime or mod(mod(y*y-x*x*x+3*x-b,prime)+prime,prime)<>0
 then raise exception 'INVALID_PUBLIC_KEY'; end if;
 return jsonb_build_object('kty','EC','crv','P-256','x',p->>'x','y',p->>'y');
end $f$;
create function bl_enrollment_gate_v1.request(p_device_id uuid,p_public_key_jwk jsonb,p_device_label text,p_signing_public_key_jwk jsonb)
returns uuid language plpgsql security definer set search_path='' as $f$
declare u uuid:=auth.uid(); enc jsonb; sig jsonb; rid uuid;
begin
 if not blid_app_gate_v1.session_valid() then raise exception 'SESSION_REQUIRED'; end if;
 if p_device_id is null or length(coalesce(p_device_label,''))>80 then raise exception 'INVALID_REQUEST'; end if;
 enc:=bl_enrollment_gate_v1.canonical_public(p_public_key_jwk);
 sig:=bl_enrollment_gate_v1.canonical_public(p_signing_public_key_jwk);
 if enc=sig then raise exception 'DISTINCT_KEYS_REQUIRED'; end if;
 perform pg_advisory_xact_lock(hashtextextended('bl-enrollment:'||u::text,0));
 if exists(select 1 from public.messaging_devices where id=p_device_id) then raise exception 'DEVICE_UNAVAILABLE'; end if;
 if (select count(*) from public.messaging_device_enrollment_requests where user_id=u and created_at>now()-interval '1 minute')>=5 then raise exception 'RATE_LIMIT'; end if;
 update public.messaging_device_enrollment_requests set status='expired' where user_id=u and status='pending' and expires_at<=now();
 if exists(select 1 from public.messaging_device_enrollment_requests where user_id=u and proposed_device_id=p_device_id and status='pending') then raise exception 'ALREADY_PENDING'; end if;
 insert into public.messaging_device_enrollment_requests(user_id,proposed_device_id,proposed_public_key_jwk,proposed_signing_public_key_jwk,proposed_key_algorithm,device_label)
 values(u,p_device_id,enc,sig,'ECDH-P256',p_device_label) returning request_id into rid;
 return rid;
end $f$;
revoke all on all functions in schema bl_enrollment_gate_v1 from public,anon,authenticated,service_role;
grant execute on function bl_enrollment_gate_v1.request(uuid,jsonb,text,jsonb) to authenticated;
create or replace function public.request_messaging_device_enrollment(p_device_id uuid,p_public_key_jwk jsonb,p_device_label text default null,p_signing_public_key_jwk jsonb default null)
returns uuid language sql security invoker set search_path='' as $f$
select bl_enrollment_gate_v1.request(p_device_id,p_public_key_jwk,p_device_label,p_signing_public_key_jwk);
$f$;
revoke all on function public.request_messaging_device_enrollment(uuid,jsonb,text,jsonb) from public,anon,authenticated,service_role;
grant execute on function public.request_messaging_device_enrollment(uuid,jsonb,text,jsonb) to authenticated;
