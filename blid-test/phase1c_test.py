"""Two isolated Chromium stores, real Web Crypto, intercepted Auth and device API."""
import base64
import hashlib
import hmac
import json
import re
import secrets
import shutil
from pathlib import Path
from uuid import uuid4
from playwright.sync_api import sync_playwright, expect

url='http://localhost:3000/phase1c'
ref='fsdusofbpwdrdvgexxyw'
base='https://'+ref+'.supabase.co'
user,blid=str(uuid4()),str(uuid4())
fixture=hashlib.sha256((user+'|'+blid).encode()).hexdigest()
html=re.sub("const expected='[0-9a-f]{64}'", "const expected='"+fixture+"'",
            Path(__file__).with_name('dist').joinpath('phase1c.html').read_text())
sessions={}
keys={}
active={}
proofs={}
requests={}
verified=[]


def handle(route):
    req=route.request
    if req.url==url:
        return route.fulfill(body=html,content_type='text/html')
    assert req.url.startswith(base+'/')
    path=req.url[len(base):]
    result={'status':'DENIED'}
    if path=='/auth/v1/token?grant_type=password':
        sid=str(uuid4())
        payload=json.dumps(dict(sub=user,session_id=sid,iss=base+'/auth/v1')).encode()
        token='mock.'+base64.urlsafe_b64encode(payload).decode().rstrip('=')+'.unsigned'
        sessions[token]=sid
        result={'access_token':token}
    else:
        token=req.headers['authorization'][7:]
        sid=sessions[token]
        if path=='/auth/v1/logout?scope=local':
            del sessions[token]
            return route.fulfill(status=204,headers={'Access-Control-Allow-Origin':'*'})
        if path=='/rest/v1/rpc/blid_test_profile_v2':
            result=dict(environment='TEST',status='SYNTHETIC_TEST_ONLY',identity_verified=False,blid=blid)
        else:
            assert path=='/rest/v1/rpc/blid_test_devices_v1'
            d=req.post_data_json
            cmd,actor,op,target,nonce,mac=[d['p_'+k] for k in ('cmd','actor','op','target','nonce','mac')]
            if cmd=='ENROLL':
                actor=str(uuid4())
                keys[actor]=secrets.token_bytes(32)
                result=dict(status='CANDIDATE',id=actor,material=keys[actor].hex())
            elif cmd=='CHALLENGE':
                if (actor not in active and op=='REQUEST') or active.get(actor):
                    nonce=str(uuid4())
                    msg='|'.join(['BLID1C',ref,blid,user,sid,actor,op,target or '-',nonce])
                    proofs[nonce]=(sid,actor,op,target,msg)
                    result=dict(status='CHALLENGE',message=msg,nonce=nonce)
            else:
                assert cmd=='PROVE'
                *ctx,msg=proofs.pop(nonce)
                assert ctx==[sid,actor,op,target]
                assert hmac.compare_digest(hmac.new(keys[actor],msg.encode(),'sha256').hexdigest(),mac)
                verified.append(op)
                if op=='REQUEST':
                    requests[actor]=sid
                    result=dict(status='PENDING',first=not active)
                elif op=='LIST':
                    result=dict(status='ACTIVE',devices=[dict(id=k,revoked=not v) for k,v in active.items()])
                elif op=='LINK':
                    assert requests[target]!=sid and active[actor]
                    active[target]=True
                    result=dict(status='DEVICE_REGISTERED')
                elif op=='REVOKE':
                    assert actor!=target and active[actor]
                    active[target]=False
                    result=dict(status='DEVICE_REVOKED')
    route.fulfill(json=result,headers={'Access-Control-Allow-Origin':'*'})


with sync_playwright() as pw:
    browser=pw.chromium.launch(executable_path=shutil.which('chromium'))
    def device():
        p=browser.new_page(viewport={'width':360,'height':800},is_mobile=True,has_touch=True)
        p.set_default_timeout(4000)
        p.route('**/*',handle)
        p.on('dialog',lambda dialog: dialog.accept())
        p.goto(url)
        return p

    def login(p):
        p.fill('#mail','b@example.invalid')
        p.fill('#password','mock')
        p.click('#login button')
        expect(p.locator('#state')).to_contain_text('TEST B confirmed')

    def request(p):
        login(p)
        p.click('#request')
        expect(p.locator('#state')).to_contain_text('WAITING')
        assert p.evaluate('local.key.extractable===false && local.key.usages.join()==="sign"')
        assert p.evaluate('sessionStorage.length+localStorage.length')==0
        assert p.evaluate('document.documentElement.scrollWidth<=innerWidth')
        return p.inner_text('#local')

    a=device()
    primary=request(a)
    assert not active
    active[primary]=True  # Simulated independent operator decision in this mock only
    a.click('#refresh')
    expect(a.locator('#state')).to_contain_text('Active devices · 1')
    b=device()
    secondary=request(b)
    assert secondary!=primary
    a.fill('#target',secondary)
    a.click('#approve')
    expect(a.locator('#state')).to_contain_text('Additional device approved')
    b.click('#refresh')
    expect(b.locator('#state')).to_contain_text('Active devices · 2')
    a.click('#inventory button')
    expect(a.locator('#state')).to_contain_text('Revocation recorded')
    b.click('#check')
    expect(b.locator('#state')).to_contain_text('Access and re-enrollment denied')
    for p in (a,b):
        p.click('#logout')
        expect(p.locator('#state')).to_contain_text('Signed out')
    a.reload()
    login(a)
    assert a.inner_text('#local')==primary
    a.click('#refresh')
    expect(a.locator('#state')).to_contain_text('Active devices · 1')
    a.click('#logout')
    expect(a.locator('#state')).to_contain_text('Signed out')
    assert not sessions and not proofs
    print('PASS two profiles, non-exportable keys, re-login, approval and revocation;',len(verified),'HMACs verified')
    browser.close()
