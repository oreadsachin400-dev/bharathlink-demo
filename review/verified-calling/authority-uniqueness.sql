-- REVIEW ONLY: run after authority-grants-rollback.sql setup, before rollback.
-- One unrevoked grant per organization/endpoint/employee.
-- Expired grants must be explicitly closed by an authorized lifecycle operation
-- before reissue. No automatic reactivation or silent extension.
create unique index authority_one_unrevoked
on bl_org_call_authority_review.grants(organization_id,endpoint_id,user_id)
where revoked_at is null;
-- Existing issue() ON CONFLICT DO NOTHING returns false on duplicate.
-- Index enforces uniqueness even with concurrent insert attempts.
