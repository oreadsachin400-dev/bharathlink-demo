# BL-CODEX-20261218-TEST-IDENTITY-ACCESS-02

Offline adapter only. From repository root run
`PYTHONPATH=tests/kyc195:tests/kyc212 python tests/kyc212/hosted-test/check_boundary.py`
with PyJWT and cryptography. Tests mock the policy and connection, never issue evidence or call Supabase.

CALL9H controls device enrollment. Its authentication lease and separate trust anchors are requirements, not identity evidence. Never accept its device certificate, its challenge key or the CALL9E video key as an identity pin. Retain the reviewed Task 195 record format and the Task 212 session policy.

Before wiring a listener, independently verify operator control and separation from applicant and service administrators, register only its public Ed25519 key with the approved issuer directory, and require the same stable synthetic subject registry as prior TEST identities. The operator context must lock the active, non-revoked assignment through transaction commit. Never load the applicant ID, operator, pins or policy from the request. The offline adapter cannot establish these properties.

No attestor role was created. The future attestor195 principal must have access only to the restricted attestation operation, no table or issuance privileges. The staged invoker functions are deliberately inaccessible. Do not grant broad privileges to make them callable. Require live authenticated session, trusted challenge, audited restricted database entry points, operator revocation enforcement at final commit and positive integration evidence before activation. No changes to public RPCs.