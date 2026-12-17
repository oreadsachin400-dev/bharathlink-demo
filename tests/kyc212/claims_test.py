import sys,time
from pathlib import Path
from uuid import uuid4
import psycopg
from psycopg.types.json import Jsonb
host=sys.argv[1]
assert host.startswith('/tmp/bl195.') and Path(host).stat().st_mode & 0o777 == 0o700
db=psycopg.connect(host=host,user='fixture195',dbname='postgres',autocommit=True)
for name in ('session.sql','claims.sql'):
    db.execute(Path(__file__).with_name(name).read_text())
sid,uid=uuid4(),uuid4()
db.execute("insert into auth212.sessions values(%s,%s,clock_timestamp()+interval '1 hour',true)",(sid,uid))
db.execute("insert into auth212.refresh_tokens values(%s,%s,false)",(uuid4(),sid))
good=dict(iss='https://fsdusofbpwdrdvgexxyw.supabase.co/auth/v1',aud='authenticated',role='authenticated',is_anonymous=False,exp=int(time.time())+60,sub=str(uid),session_id=str(sid))
def check(label,claims,expected=False):
    assert db.execute('select auth212.claims_live(%s)',(Jsonb(claims),)).fetchone()[0] is expected,label
    print('PASS',label,flush=True)
check('trusted claims accepted',good,True)
for key,value in [('iss','https://other.invalid/auth/v1'),('aud','anon'),('role','service_role'),('is_anonymous',True),('is_anonymous','false'),('exp',str(good['exp'])),('exp',0),('exp',1.5),('sub',str(uuid4())),('session_id',str(uuid4())),('sub','bad-uuid')]:
    check('reject '+key+' '+str(value),dict(good,**{key:value}))
for key in good:
    check('missing '+key,{k:v for k,v in good.items() if k!=key})
check('null claims',None)
for role in ('anon','authenticated','service_role'):
    assert not db.execute("select has_function_privilege(%s,'auth212.claims_live(jsonb)','EXECUTE')",(role,)).fetchone()[0]
    print('PASS restricted '+role,flush=True)
