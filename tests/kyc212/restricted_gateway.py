from signature import verify
from psycopg.types.json import Jsonb
def finish(db,token,bearer,challenge,keys):
    claims=verify(token,keys)
    if not db.autocommit:
        raise ValueError("dedicated autocommit connection required")
    with db.transaction():
        if db.execute("select current_user").fetchone()[0] != "verifier212":
            raise ValueError("restricted verifier role required")
        return db.execute("select gate195.verified_finish212(%s,%s,%s)",(Jsonb(claims),bearer,challenge)).fetchone()[0]
