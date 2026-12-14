-- REVIEW ONLY: combined legacy session guard, not installed.
-- Preserve user-row locking and require live refresh token.
create function bl_legacy_continuity_v2.session_live_review(u uuid,s uuid)
returns boolean language plpgsql security invoker set search_path='' as $$
begin
 perform 1 from auth.sessions a join auth.users b on b.id=a.user_id
 where a.id=s and a.user_id=u and a.oauth_client_id is null
 and (a.not_after is null or a.not_after>clock_timestamp())
 and b.is_anonymous is false and b.email_confirmed_at is not null
 and b.deleted_at is null and (b.banned_until is null or b.banned_until<=clock_timestamp())
 for share of a,b nowait;
 if not found then return false; end if;
 perform 1 from auth.refresh_tokens where session_id=s and revoked is false for share nowait;
 return found;
exception when lock_not_available then return false;
end $$;
revoke all on function bl_legacy_continuity_v2.session_live_review(uuid,uuid) from public,anon,authenticated,service_role;
-- Candidate only: issue, claim, finish and lookup must all use the same
-- guard in their own transaction after approval. No release change.
