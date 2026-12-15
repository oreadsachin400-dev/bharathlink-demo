# Private transport release gate

Hosted TEST evidence: net.http_request_queue and net._http_response have PUBLIC read/write ACLs and no RLS. postgres lacks grant option; rollback revoke test failed both assertions. Do not enable verifier LOGIN or use postgres/service-role credentials as a workaround.

Preferred next experiment: disposable isolated PostgreSQL with restricted verifier login, TLS, no PUBLIC application/network privileges, exact approved-challenge read and atomic finish only. Verify independent connection permissions, signed JWT and P-256 proof, replay and rollback. Hosted integration remains blocked until provider-supported ACL remediation or separately reviewed narrow authenticated transport is demonstrated. A separate verifier database alone does not authorize writes to the existing BLID database.

Keep hosted registration and Calling gateway disabled; preserve recovery and production. No credentials in Git or chat. No production PASS.
