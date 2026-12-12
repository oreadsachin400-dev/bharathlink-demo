-- TEST only. Applied after synthetic rollback tests.
create function bl_mail_internal_v1.set_read(p_message_id uuid,p_read boolean)
returns void language plpgsql security definer set search_path='' as $f$
declare u uuid:=auth.uid();
begin
 if not blid_app_gate_v1.session_valid() then raise exception 'SESSION_REQUIRED'; end if;
 if p_read is null or p_message_id is null then raise exception 'INVALID_REQUEST'; end if;
 update public.bharatmail_messages set read_at=case when p_read then coalesce(read_at,now()) else null end
 where id=p_message_id and recipient_user_id=u;
 if not found then raise exception 'MESSAGE_UNAVAILABLE'; end if;
 insert into public.bharatmail_recipient_state(message_id,recipient_user_id,is_unread,updated_at)
 values(p_message_id,u,not p_read,now())
 on conflict(message_id,recipient_user_id) do update set is_unread=excluded.is_unread,updated_at=excluded.updated_at;
end $f$;
revoke all on function bl_mail_internal_v1.set_read(uuid,boolean) from public,anon,authenticated,service_role;
grant execute on function bl_mail_internal_v1.set_read(uuid,boolean) to authenticated;
create function public.mark_bharatmail_read(p_message_id uuid)
returns void language sql security invoker set search_path='' as $f$
 select bl_mail_internal_v1.set_read(p_message_id,true);
$f$;
create function public.mark_bharatmail_unread(p_message_id uuid)
returns void language sql security invoker set search_path='' as $f$
 select bl_mail_internal_v1.set_read(p_message_id,false);
$f$;
revoke all on function public.mark_bharatmail_read(uuid),public.mark_bharatmail_unread(uuid) from public,anon,authenticated,service_role;
grant execute on function public.mark_bharatmail_read(uuid),public.mark_bharatmail_unread(uuid) to authenticated;
