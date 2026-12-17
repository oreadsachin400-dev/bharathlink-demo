"""Private TEST preflight only. No listener, signing, role elevation or issuance.
Start Python with trusted tests/kyc195 and tests/kyc212 on the import path.
"""
import json
from uuid import UUID
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from adapter import canonical, submit
from durable_policy import DurablePolicy


class EvidenceBridge:
    def __init__(self, policy, applicant, locked_operator):
        # All three inputs are server configuration, never HTTP fields.
        if not isinstance(policy, DurablePolicy) or not isinstance(applicant, UUID) or not applicant.int:
            raise ValueError("missing policy or target")
        self.policy, self.target, self.operator = policy, applicant, locked_operator

    def stage(self, db, token, challenge, record, signature):
        # Caller supplies a dedicated attestation-only connection. Do not use
        # issuer, owner, service-role or client connections. No user-set GUCs.
        if not db.autocommit or db.info.transaction_status != 0:
            raise ValueError("require idle connection")
        if not isinstance(challenge, UUID) or not challenge.int or type(record) is not dict:
            raise ValueError("invalid challenge")
        data = json.loads(canonical(record))
        with self.operator() as (principal, pin), db.transaction():
            if (not isinstance(principal, UUID) or not principal.int or principal == self.target
                    or not isinstance(pin, Ed25519PublicKey)):
                raise PermissionError("independent operator required")
            claims = self.policy.verify(token)
            if (claims['sub'] != str(self.target) or data.get('account') != claims['sub']
                    or data.get('sid') != claims['session_id'] or data.get('challenge') != str(challenge)):
                raise PermissionError("session or challenge mismatch")
            for field in ('sid','evidence'):
                value = UUID(data[field])
                if not value.int or str(value) != data[field]:
                    raise ValueError("invalid identifier")
            # Only an already authorized, independently authenticated decision
            # reaches gate195.attest. Never infer NO_MATCH from email or login.
            if data.get('outcome') == 'NO_MATCH':
                subject = UUID(data['subject'])
                if not subject.int or str(subject) != data['subject'] or subject in (
                        self.target, principal, challenge, UUID(data['sid']), UUID(data['evidence'])):
                    raise ValueError("invalid independent subject")
            if db.execute("select session_user,current_user").fetchone() != (
                    'attestor195', 'attestor195'):
                raise PermissionError("wrong database principal")
            submit(db, pin, data, signature)
            if self.policy.verify(token) != claims:
                raise PermissionError("session changed")
