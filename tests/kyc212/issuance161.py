"""Single-authority TEST fixture. Never accept keys or decoded claims from the caller."""
from durable_policy import DurablePolicy
from psycopg.types.json import Jsonb
from psycopg.pq import TransactionStatus

class IssuancePolicy(DurablePolicy):
    def finish(self, db, token, bearer, challenge):
        if not db.autocommit or db.info.transaction_status != TransactionStatus.IDLE:
            raise ValueError("dedicated idle connection required")
        # Install, invalidation and issuance all use the same policy lock.
        # A successful rotation cannot interleave between verification and commit.
        with self._lock:
            claims = self.verify(token)
            with db.transaction():
                login, role, name = db.execute(
                    "select session_user,current_user,current_database()").fetchone()
                if (login,role,name) != ('issuer161','issuer161','postgres'):
                    raise ValueError("wrong fixture login")
                db.execute("set local role verifier212")
                result = db.execute(
                    "select gate195.verified_finish212(%s,%s,%s)",
                    (Jsonb(claims),bearer,challenge)).fetchone()[0]
                # Covers TTL expiry or token expiry while waiting for database locks.
                if self.verify(token) != claims:
                    raise ValueError("claims changed")
            return result
