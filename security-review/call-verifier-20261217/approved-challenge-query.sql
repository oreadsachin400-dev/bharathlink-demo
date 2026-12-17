-- Review query only; no grants or deployment.
-- $1 nonce, $2 verified account UUID, $3 verified session UUID.
select c.nonce, c.account_id::text as account, c.session_id::text as session,
 c.device_id::text as device, l.blid::text as blid, a.approval_id::text as approval,
 c.fingerprint, floor(extract(epoch from c.issued_at)*1000)::bigint as "issuedAt",
 floor(extract(epoch from c.expires_at)*1000)::bigint as "expiresAt",
 floor(extract(epoch from least(a.expires_at,p.expires_at))*1000)::bigint as "approvalExpiresAt",
 false as consumed, true as approved,
 jsonb_build_object('kty','EC','crv','P-256','x',k.x,'y',k.y) as "publicKey"
from blid_call_test.enrolment_challenge_candidate c
join blid_call_test.enrolment_operator_candidate a on a.nonce=c.nonce
join blid_call_test.pending_public_key_candidate k on k.nonce=c.nonce
join blid_core_v1_test.account_links l on l.account_id=c.account_id
join blid_core_v1_test.device_approvals p on p.id=a.approval_id and p.blid=l.blid and p.device_token=c.device_id
where c.nonce=$1 and c.account_id=$2::uuid and c.session_id=$3::uuid
and c.consumed_at is null and a.consumed_at is null and p.consumed_at is null
and p.operation='BOOTSTRAP'
and c.issued_at<=statement_timestamp() and p.issued_at<=statement_timestamp()
and c.expires_at>statement_timestamp() and a.expires_at>statement_timestamp() and p.expires_at>statement_timestamp()
and blid_call_test.bootstrap_session_candidate(c.account_id,c.session_id);
