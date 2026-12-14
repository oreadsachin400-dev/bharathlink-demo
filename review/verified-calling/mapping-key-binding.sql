-- REVIEW ONLY. Requires prior bridge, mapping and session guard candidates.
-- Digest format: SHA256 UTF8 of PostgreSQL canonical jsonb text.
-- This is a database-local format, not an RFC 7638 thumbprint.
create function bl_bootstrap_review.mapping_key_bound(p_id uuid)
returns boolean language plpgsql security invoker set search_path='' as $$
declare r bl_bootstrap_review.requests%rowtype; k jsonb; tr jsonb; digest_hex text;
begin
 if bl_bootstrap_review.mapping_context_matches(p_id) is not true then return false; end if;
 select q.* into r from bl_bootstrap_review.requests q
 join bl_bootstrap_review.device_mapping_candidates m on m.request_id=q.id where m.id=p_id;
 if not found or bl_legacy_continuity_v2.session_live_review(r.account_id,r.session_id) is not true then return false; end if;
 select transcript::jsonb into tr from bl_legacy_continuity_v2.challenges where id=r.continuity_id and state='PROVEN';
 if not found then return false; end if;
 if tr->>'domain' is distinct from 'BHARATHLINK_LEGACY_CONTINUITY_V2'
 or tr->>'id' is distinct from r.continuity_id::text
 or tr->>'userId' is distinct from r.account_id::text
 or tr->>'sessionId' is distinct from r.session_id::text
 or tr->>'deviceId' is distinct from r.device_id::text then return false; end if;
 k:=tr->'signingPublic';
 if k is null or bl_enrollment_gate_v1.canonical_public(k) is distinct from k then return false; end if;
 digest_hex:=pg_catalog.encode(extensions.digest(pg_catalog.convert_to(k::text,'UTF8'),'sha256'),'hex');
 return digest_hex=r.signing_key_digest;
exception when invalid_text_representation or lock_not_available then return false;
end $$;
revoke all on function bl_bootstrap_review.mapping_key_bound(uuid) from public,anon,authenticated,service_role;
-- Consistency check only. No signature verification or trust grant here.
-- Atomic shared revocation locks and independent identity evidence remain mandatory.
