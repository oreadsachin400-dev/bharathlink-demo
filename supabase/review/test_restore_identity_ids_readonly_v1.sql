-- TEST only. Legacy service IDs, not permanent BLID.
create function public.get_my_identity_ids()
returns table(user_id uuid,display_name text,legal_name_verified boolean,verified_legal_name text,legacy_messaging_id text,legacy_bharatmail_address text,permanent_messaging_id text,permanent_bharatmail_address text,permanent_ids_issued_at timestamptz,identity_id_state text)
language plpgsql stable security invoker set search_path='' as $f$
begin
 if not blid_app_gate_v1.session_valid() then raise exception 'SESSION_REQUIRED'; end if;
 return query select p.user_id,p.display_name,coalesce(p.legal_name_verified,false),
 case when coalesce(p.legal_name_verified,false) then coalesce(p.verified_legal_name,p.legal_name) else null end,
 p.messaging_id,coalesce(p.bharatmail_address,p.bharatmail_id),p.permanent_messaging_id,p.permanent_bharatmail_address,p.permanent_ids_issued_at,
 case when p.permanent_messaging_id is not null and p.permanent_bharatmail_address is not null and p.permanent_ids_issued_at is not null then 'issued' when coalesce(p.legal_name_verified,false) then 'verified_pending_issue' else 'verification_pending' end::text
 from public.profiles p where p.user_id=auth.uid();
end $f$;
revoke all on function public.get_my_identity_ids() from public,anon,authenticated,service_role;
grant execute on function public.get_my_identity_ids() to authenticated;
comment on function public.get_my_identity_ids() is 'Legacy service identifiers only; not a BLID, legal identity provider assertion, or issuance API.';
