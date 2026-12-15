"""Offline mobile contract. pip install playwright and supply Chromium."""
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

url='http://localhost:3000/phase2a'
ref='fsdusofbpwdrdvgexxyw'
base='https://'+ref+'.supabase.co'
uid,blid,sid,actor=[str(uuid4()) for _ in range(4)]
expected=hashlib.sha256((uid+'|'+blid).encode()).hexdigest()
key=secrets.token_bytes(32)
payload=base64.urlsafe_b64encode(json.dumps(dict(sub=uid,session_id=sid,iss=base+'/auth/v1')).encode()).decode().rstrip('=')
jwt='mock.'+payload+'.test'
html=re.sub("const expected='[a-f0-9]{64}'","const expected='"+expected+"'",
            Path(__file__).with_name('dist').joinpath('phase2a.html').read_text())
pending={}
verified=[]



def intercept(route):
    req=route.request
    if req.url==url:
        return route.fulfill(body=html,content_type='text/html')
    assert req.url.startswith(base+'/')
    path=req.url[len(base):]
    if path=='/auth/v1/token?grant_type=password':
        data=dict(access_token=jwt)
    else:
        assert req.headers['authorization']=='Bearer '+jwt
        if path=='/auth/v1/logout?scope=local':
            return route.fulfill(status=204,headers={'Access-Control-Allow-Origin':'*'})
        if path=='/rest/v1/rpc/blid_test_profile_v2':
            data=dict(status='SYNTHETIC_TEST_ONLY',environment='TEST',identity_verified=False,blid=blid)
        else:
            assert path=='/rest/v1/rpc/blid_test_call_v1'
            body=req.post_data_json
            op=body['p_op']
            assert body['p_device']==actor
            nonce=body['p_nonce']
            if not nonce:
                nonce=str(uuid4())
                msg='|'.join(['BLID2A',ref,blid,uid,sid,actor,op,body['p_ref'] or '-',
                              hashlib.sha256((body['p_code'] or '').encode()).hexdigest(),nonce])
                pending[nonce]=msg
                data=dict(status='CHALLENGE',message=msg,nonce=nonce)
            else:
                assert hmac.compare_digest(hmac.new(key,pending.pop(nonce).encode(),'sha256').hexdigest(),body['p_mac'])
                verified.append(op)
                if op=='SEARCH':
                    data=dict(status='DIRECTORY',entries=[dict(name='TEST River Bank',state='VERIFIED',callback='0000010100',
                     dept='Care',branch='Central',domain='river.invalid',care='01',fraud='02',grievance='03',escalation='04',
                     reviewed='2026-12-15',expires='2027-01-14')])
                else:
                    assert op=='INVITE'
                    data=dict(status='SIM_REQUIRED')
            data['origin']='SYNTHETIC_TEST_ONLY'
    route.fulfill(json=data,headers={'Access-Control-Allow-Origin':'*'})


def login(page):
    page.fill('#mail','fixture@example.invalid')
    page.fill('#pw','mock')
    page.click('#login button')


with sync_playwright() as pw:
    browser=pw.chromium.launch(executable_path=shutil.which('chromium'))
    p=browser.new_page(viewport={'width':360,'height':800},is_mobile=True,has_touch=True)
    for width in (360,390):
        p.set_viewport_size(dict(width=width,height=810))
        p.goto(url)
        for i,label in enumerate(['AUTHENTICATED']*3+['UNVERIFIED','REVOKED','UNVERIFIED','UNVERIFIED','UNVERIFIED','NETWORK VERIFIED','BLID LINKED']):
            p.select_option('#scenario',str(i))
            expect(p.locator('dd').nth(1)).to_have_text(label)
            assert p.evaluate('document.documentElement.scrollWidth<=innerWidth')
            assert not p.locator('a[href^="tel:"]').count()
        p.select_option('#scenario','7')
        p.click('#callback')
        expect(p.locator('#feedback')).to_contain_text('0000010100')
        p.click('#report')
        expect(p.locator('#feedback')).to_contain_text('Nothing sent')
        p.click('#block')
        expect(p.locator('#feedback')).to_contain_text('Blocked')
    print('20 simulation labels, both mobile widths and demo controls passed')
    html=html.replace('if(!false){','if(!true){')
    p.route('**/*',intercept)
    p.set_default_timeout(4500)
    p.goto(url)
    assert p.evaluate('document.documentElement.scrollWidth<=innerWidth')
    login(p)
    expect(p.locator('#state')).to_contain_text('No Phase 1C browser key')
    p.evaluate("""async ([actor,raw])=>{
      const key=await crypto.subtle.importKey('raw',new Uint8Array(raw),{name:'HMAC',hash:'SHA-256'},false,['sign']);
      await new Promise((resolve,reject)=>{
        const r=indexedDB.open('bharathlink-device-test-v1',1);
        r.onupgradeneeded=()=>r.result.createObjectStore('keys');
        r.onsuccess=()=>{
          const tx=r.result.transaction('keys','readwrite');
          tx.objectStore('keys').add({key,id:actor},expected);
          tx.oncomplete=resolve;tx.onabort=reject;
        };
      });
    }""",[actor,list(key)])
    login(p)
    expect(p.locator('#state')).to_contain_text('PASS')
    assert verified==['SEARCH','INVITE']
    p.click('#logout')
    expect(p.locator('#state')).to_contain_text('signed out')
    print('Mock sign-in, browser key, signed directory and SIM rejection, logout passed')
    browser.close()
