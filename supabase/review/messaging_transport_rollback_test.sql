begin;
-- Synthetic users, devices and opaque envelope fixtures only; no cryptographic claim.
do $t$
declare a uuid:=gen_random_uuid(); b uuid:=gen_random_uuid(); c uuid:=gen_random_uuid();
 da uuid:=gen_random_uuid(); db uuid:=gen_random_uuid(); dc uuid:=gen_random_uuid(); pending_device uuid:=gen_random_uuid();
 cv uuid; mid uuid; req uuid; env jsonb; pub jsonb:='{"kty":"EC","crv":"P-256","x":"axfR8uEsQkf4vOblY6RA8ncDfYEt6zOg9KE5RdiYwpY","y":"T-NC4v4af5uO5-tKfA-eFivOM1drMV7Oy7ZAaDe_UfU"}';
begin
 insert into auth.users(id) values(a),(b),(c);
 insert into public.messaging_devices(id,user_id,public_key_jwk,key_algorithm) values(da,a,pub,'ECDH-P256'),(db,b,pub,'ECDH-P256'),(dc,c,pub,'ECDH-P256');
 if has_table_privilege('authenticated','public.messaging_devices','INSERT') or has_function_privilege('authenticated','public.bl20_commit_device_approval(uuid,uuid,uuid,text,text)','EXECUTE') then raise exception 'UNSAFE_GRANT'; end if;
 execute 'set local role authenticated';
 perform set_config('request.jwt.claim.sub',a::text,true);
 perform set_config('request.jwt.claims',jsonb_build_object('sub',a,'role','authenticated')::text,true);
 cv:=public.create_direct_conversation(b);
 if public.create_direct_conversation(b)<>cv then raise exception 'DUPLICATE_CONVERSATION'; end if;
 if (select count(*) from public.get_conversation_messaging_devices(cv))<>2 then raise exception 'DEVICE_LIST'; end if;
 req:=public.request_messaging_device_enrollment(pending_device,pub,'synthetic review',pub);
 if req is null or public.is_my_messaging_device_active(pending_device) then raise exception 'PENDING_NOT_BLOCKED'; end if;
 env:=jsonb_build_array(jsonb_build_object('recipient_user_id',a,'recipient_device_id',da,'ciphertext','opaque-a-fixture','iv','fixture-iv','eph_pub',pub,'encryption_version',2),jsonb_build_object('recipient_user_id',b,'recipient_device_id',db,'ciphertext','opaque-b-fixture','iv','fixture-iv','eph_pub',pub,'encryption_version',2));
 begin perform public.send_encrypted_message_v2(cv,pending_device,gen_random_uuid(),'opaque','iv',env); raise exception 'UNEXPECTED'; exception when others then if sqlerrm<>'Sender device is not active' then raise; end if; end;
 begin perform public.send_encrypted_message_v2(cv,da,gen_random_uuid(),'opaque','iv',jsonb_build_array(env->0)); raise exception 'UNEXPECTED'; exception when others then if sqlerrm<>'Recipient device coverage mismatch' then raise; end if; end;
 mid:=public.send_encrypted_message_v2(cv,da,gen_random_uuid(),'opaque-message-fixture','fixture-iv',env);
 if not exists(select 1 from public.get_my_encrypted_messages_v2_for_conversation(da,cv) where message_id=mid and wrapped_key='opaque-a-fixture') then raise exception 'SENDER_HISTORY'; end if;
 perform set_config('request.jwt.claim.sub',b::text,true);
 perform set_config('request.jwt.claims',jsonb_build_object('sub',b,'role','authenticated')::text,true);
 if not exists(select 1 from public.get_my_encrypted_messages_v2_for_conversation(db,cv) where message_id=mid and wrapped_key='opaque-b-fixture') then raise exception 'RECIPIENT_HISTORY'; end if;
 begin perform public.get_my_encrypted_messages_v2_for_conversation(da,cv); raise exception 'UNEXPECTED'; exception when others then if sqlerrm<>'Invalid device' then raise; end if; end;
 perform set_config('request.jwt.claim.sub',c::text,true);
 perform set_config('request.jwt.claims',jsonb_build_object('sub',c,'role','authenticated')::text,true);
 if exists(select 1 from public.get_conversation_messaging_devices(cv)) then raise exception 'OUTSIDER_DEVICE_LIST'; end if;
 begin perform public.get_my_encrypted_messages_v2_for_conversation(dc,cv); raise exception 'UNEXPECTED'; exception when others then if sqlerrm<>'Conversation unavailable' then raise; end if; end;
 begin perform public.send_encrypted_message_v2(cv,dc,gen_random_uuid(),'opaque','iv',env); raise exception 'UNEXPECTED'; exception when others then if sqlerrm<>'Not a conversation member' then raise; end if; end;
 execute 'reset role';
 if (select count(*) from public.message_envelopes where message_id=mid)<>2 then raise exception 'ENVELOPE_COUNT'; end if;
end $t$;
rollback;
select 'PASS: synthetic transport and access guards; rollback; no crypto assurance' as result;