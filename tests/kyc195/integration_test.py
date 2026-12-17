import sys, secrets, time
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier
from uuid import uuid4
from pathlib import Path
import psycopg
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from adapter import canonical, submit

host = sys.argv[1]
assert host.startswith('/tmp/bl195.') and Path(host).stat().st_mode & 0o777 == 0o700
def connect(role):
    return psycopg.connect(host=host,user=role,dbname='postgres',autocommit=True,options='-c statement_timeout=7000')
admin, gateway, verifier = map(connect, ('fixture195','gateway195','verifier195'))
signer=Ed25519PrivateKey.generate()
pin=signer.public_key()
def check(label, condition):
    if not condition: raise AssertionError(label)
    print('PASS', label)
def deny(label, fn, expected):
    try: fn()
    except expected: check(label,True); return
    raise AssertionError(label)
def scalar(sql,*args,db=admin):
    return db.execute(sql,args).fetchone()[0]
def session(account=None):
    account=account or uuid4()
    sid,token=uuid4(),secrets.token_urlsafe(32)
    admin.execute("insert into gate195.sessions values(%s,%s,sha256(convert_to(%s,'UTF8')),now()+interval '1 hour',true)",(sid,account,token))
    return account,sid,token
def record(s,decision='NO_MATCH',subject=None,evidence=None):
    nonce=scalar('select gate195.start(%s)',s[2],db=gateway)
    return dict(account=str(s[0]),sid=str(s[1]),challenge=str(nonce),evidence=str(evidence or uuid4()),
        outcome=decision,subject=str(subject or uuid4()) if decision=='NO_MATCH' else None,
        provider='SYNTHETIC_TEST_ONLY',purpose='BLID/TEST/195/registration',deadline=int(time.time())+65)
def attest(r):
    submit(verifier,pin,r,signer.sign(canonical(r)))
    return r
def finish(s,r,db=gateway):
    return scalar('select gate195.finish(%s,%s::uuid)',s[2],r['challenge'],db=db)
def race(items):
    barrier=Barrier(len(items))
    def task(item):
        with connect('gateway195') as db:
            barrier.wait(timeout=10)
            try: return finish(*item,db=db)['action']
            except psycopg.errors.RaiseException as e:
                if e.diag.message_primary=='challenge denied': return 'REPLAY'
                raise
    with ThreadPoolExecutor(max_workers=len(items)) as pool: return sorted(pool.map(task,items))

a=session(); b=session(); other=session(a[0])
err=psycopg.errors.RaiseException
priv=psycopg.errors.InsufficientPrivilege
deny('unverified session cannot open challenge',lambda:scalar("select gate195.start('invalid')",db=gateway),err)
deny('gateway cannot invoke raw issuance',lambda:gateway.execute("select blid_core_v1_test.register_synthetic('NO_MATCH',gen_random_uuid())"),priv)
deny('gateway cannot forge attestations',lambda:gateway.execute('select gate195.attest(null,null,null,null,null,null,null)'),priv)
deny('verifier cannot issue',lambda:verifier.execute('select gate195.finish(null,null)'),priv)
deny('gateway cannot read subjects',lambda:gateway.execute('select * from gate195.verified'),priv)
person=uuid4()
r=record(a,subject=person)
deny('OTP or session alone cannot issue',lambda:finish(a,r),err)
deny('untrusted signer',lambda:submit(verifier,pin,r,Ed25519PrivateKey.generate().sign(canonical(r))),InvalidSignature)
deny('signed subject substitution',lambda:submit(verifier,pin,dict(r,subject=str(uuid4())),signer.sign(canonical(r))),InvalidSignature)
deny('foreign provider refused',lambda:attest(dict(r,provider='OTHER')),ValueError)
deny('signed wrong account',lambda:attest(dict(r,account=str(b[0]))),err)
deny('signed wrong session',lambda:attest(dict(r,sid=str(other[1]))),err)
attest(r)
deny('foreign bearer denied',lambda:finish(b,r),err)
deny('different session same account denied',lambda:finish(other,r),err)
issued=finish(a,r)
check('identity and account link committed together',issued['action']=='ISSUED_TEST_BLID' and
    scalar('select blid::text from blid_core_v1_test.account_links where account_id=%s',a[0])==issued['blid'])
deny('challenge replay',lambda:finish(a,r),err)
deny('duplicate evidence on different challenge',lambda:attest(record(b,evidence=r['evidence'])),psycopg.errors.UniqueViolation)
# Seed only synthetic guard fixtures, including a retired number.
admin.execute('insert into blid_core_v1_test.mobile_bindings(blid,number_token,unbound_at) values(%s,gen_random_uuid(),clock_timestamp()+interval \'1 second\')',(issued['blid'],))
admin.execute('insert into blid_core_v1_test.identity_devices(device_token,blid) values(gen_random_uuid(),%s)',(issued['blid'],))
def snapshot():
    return [admin.execute('select * from blid_core_v1_test.'+t).fetchall() for t in ('mobile_bindings','identity_devices')]
before=snapshot()
duplicate=finish(b,attest(record(b,subject=person)))
check('repeat person gets recovery without BLID disclosure',duplicate=={'outcome':'EXACT_MATCH','action':'SECURE_RECOVERY_REQUIRED'})
check('recovery cannot relink account',not scalar('select exists(select from blid_core_v1_test.account_links where account_id=%s)',b[0]))
check('linked account cannot mint second identity',finish(other,attest(record(other)))['action']=='HUMAN_REVIEW')
for outcome,action in [('POSSIBLE_MATCH','HUMAN_REVIEW'),('EXACT_MATCH','SECURE_RECOVERY_REQUIRED'),('UNKNOWN','PENDING'),('UNAVAILABLE','PENDING')]:
    d=attest(record(b,outcome))
    check(outcome+' retained through ledger',finish(b,d)=={'outcome':outcome,'action':action} and
        scalar('select outcome from gate195.routes where challenge=%s',d['challenge'])==outcome)
check('no uncertain, duplicate or recovery issuance',scalar('select count(*) from blid_core_v1_test.identities')==1)
deny('invalid outcome fails closed',lambda:attest(record(b,'OTHER')),psycopg.errors.CheckViolation)
deny('expired signed evidence',lambda:attest(dict(record(b),deadline=int(time.time())-1)),err)
expired=attest(record(b))
admin.execute("update kyc_ledger_test.challenges set expires_at=now() where id=%s",(expired['challenge'],))
deny('expired challenge after verification',lambda:finish(b,expired),err)
for field,expr in [('active','false'),('expires','now()')]:
    blocked=session(); receipt=attest(record(blocked))
    admin.execute('update gate195.sessions set '+field+'='+expr+' where sid=%s',(blocked[1],))
    deny('session '+field+' rechecked at commit',lambda:finish(blocked,receipt),err)
shared=uuid4()
accounts=[session() for _ in range(6)]
results=race([(s,attest(record(s,subject=shared))) for s in accounts])
check('six concurrent accounts produce one issuance and five recovery routes',
    results.count('ISSUED_TEST_BLID')==1 and results.count('SECURE_RECOVERY_REQUIRED')==5)
check('one durable link per person',scalar('select count(*) from blid_core_v1_test.account_links l join blid_core_v1_test.identities i using(blid) where i.synthetic_subject=%s',shared)==1)
u=session(); v=session(u[0])
check('two sessions cannot race a second BLID',race([(s,attest(record(s))) for s in (u,v)])==['HUMAN_REVIEW','ISSUED_TEST_BLID'])
z=session(); request=attest(record(z))
check('simultaneous challenge submissions consume once',race([(z,request)]*4)==['ISSUED_TEST_BLID','REPLAY','REPLAY','REPLAY'])
# Fault after identity, account link and evidence writes, before successful return.
f=session(); pending=attest(record(f))
admin.execute("""create function gate195.fail_route() returns trigger language plpgsql as $$
begin if current_setting('test.fail195',true)='on' then raise exception 'forced failure'; end if; return new; end$$;
create trigger fault after insert on gate195.routes for each row execute function gate195.fail_route()""")
gateway.execute("set test.fail195='on'")
deny('injected failure aborts transaction',lambda:finish(f,pending),err)
gateway.execute("set test.fail195='off'")
check('rollback restores challenge, ledger, identity, link and route',scalar("""
 select (select consumed_at is null from kyc_ledger_test.challenges where id=%s)
 and not exists(select from kyc_ledger_test.evidence where challenge_id=%s)
 and not exists(select from blid_core_v1_test.identities where synthetic_subject=%s)
 and not exists(select from blid_core_v1_test.account_links where account_id=%s)
 and not exists(select from gate195.routes where challenge=%s)""",pending['challenge'],pending['challenge'],pending['subject'],f[0],pending['challenge']))
check('retry succeeds after rollback',finish(f,pending)['action']=='ISSUED_TEST_BLID')
check('mobile tombstone and device state preserved',snapshot()==before)
check('no orphan identities or links',scalar('select count(*) from blid_core_v1_test.identities full join blid_core_v1_test.account_links using(blid) where synthetic_subject is null or account_id is null')==0)
