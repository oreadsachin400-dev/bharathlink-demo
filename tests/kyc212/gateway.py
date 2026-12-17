"""Isolated trusted gateway prototype; no HTTP endpoint or hosted credentials."""
from signature import verify
def finish(db,token,fixture_bearer,challenge,keys):
    claims=verify(token,keys)
    # Transaction must be owned by this call, not a caller-controlled outer transaction.
    if not db.autocommit:
        raise ValueError("dedicated autocommit connection required")
    with db.transaction():
        row=db.execute("select (s).sid,(s).account_id from (select gate195.auth(%s) s) q",(fixture_bearer,)).fetchone()
        if row is None or str(row[0])!=claims["session_id"] or str(row[1])!=claims["sub"]:
            raise ValueError("session binding mismatch")
        from psycopg.types.json import Jsonb
        if not db.execute("select auth212.claims_live(%s)",(Jsonb(claims),)).fetchone()[0]:
            raise ValueError("session authority denied")
        return db.execute("select gate195.finish212(%s,%s,to_timestamp(%s))",(fixture_bearer,challenge,claims["exp"])).fetchone()[0]
