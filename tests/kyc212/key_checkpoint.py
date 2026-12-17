"""Local durable checkpoint prototype. Does not resist storage rollback."""
import sqlite3,hashlib
from cryptography.hazmat.primitives import serialization
class Checkpoint:
    def __init__(self,path):
        self.db=sqlite3.connect(path,isolation_level=None)
        self.db.execute("pragma synchronous=FULL")
        self.db.execute("create table if not exists state(id integer primary key check(id=1),version integer not null)")
        self.db.execute("create table if not exists keys(kid text primary key,digest text not null,retired integer not null)")
        self.db.execute("insert or ignore into state values(1,-1)")
    def advance(self,version,keys):
        if type(version) is not int or version<0 or not keys:
            raise ValueError("invalid snapshot")
        digests={k:hashlib.sha256(v.public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo)).hexdigest() for k,v in keys.items()}
        self.db.execute("begin immediate")
        try:
            old=self.db.execute("select version from state where id=1").fetchone()[0]
            if version<=old: raise ValueError("stale checkpoint")
            rows=self.db.execute("select kid,digest,retired from keys").fetchall()
            for kid,digest,retired in rows:
                if kid in digests and (retired or digests[kid]!=digest):
                    raise ValueError("retired or substituted key")
                if kid not in digests:
                    self.db.execute("update keys set retired=1 where kid=?",(kid,))
            for kid,digest in digests.items():
                self.db.execute("insert or ignore into keys values(?,?,0)",(kid,digest))
            self.db.execute("update state set version=? where id=1",(version,))
            self.db.execute("commit")
        except BaseException:
            self.db.execute("rollback")
            raise
    def close(self):
        self.db.close()
