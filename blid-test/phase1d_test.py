"""Offline mobile contract. pip install playwright Pillow zxing-cpp and supply Chromium."""
import base64
import hashlib
import hmac
import io
import json
import re
import secrets
import shutil
from pathlib import Path
from uuid import uuid4

from PIL import Image
from playwright.sync_api import sync_playwright, expect
import zxingcpp

url='http://localhost:3000/phase1d'
ref='fsdusofbpwdrdvgexxyw'
base='https://'+ref+'.supabase.co'
uid,blid,sid,actor=[str(uuid4()) for _ in range(4)]
expected=hashlib.sha256((uid+'|'+blid).encode()).hexdigest()
key=secrets.token_bytes(32)
payload=base64.urlsafe_b64encode(json.dumps(dict(sub=uid,session_id=sid,iss=base+'/auth/v1')).encode()).decode().rstrip('=')
jwt='mock.'+payload+'.test'
html=re.sub("const expected='[a-f0-9]{64}'","const expected='"+expected+"'",
            Path(__file__).with_name('dist').joinpath('phase1d.html').read_text())
mode='UNASSIGNED'
pending={}
verified=[]
qr=secrets.token_hex(32)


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
            assert path=='/rest/v1/rpc/blid_test_sim_v1'
            body=req.post_data_json
            op=body['p_op']
            assert body['p_device']==actor
            nonce=body['p_nonce']
            if not nonce:
                nonce=str(uuid4())
                msg='|'.join(['BLID1D',ref,blid,uid,sid,actor,op,body['p_ref'] or '-',
                              hashlib.sha256((body['p_code'] or '').encode()).hexdigest(),nonce])
                pending[nonce]=msg
                data=dict(status='CHALLENGE',message=msg,nonce=nonce)
            else:
                assert hmac.compare_digest(hmac.new(key,pending.pop(nonce).encode(),'sha256').hexdigest(),body['p_mac'])
                verified.append(op)
                if op=='STATUS':
                    data=dict(status='SYNTHETIC_TEST_ONLY',channel=mode,bindings=[])
                elif op=='PAIR':
                    data=dict(status='SCAN_REQUIRED',qr=qr,id=str(uuid4()))
                else:
                    data=dict(status='DENIED')
            data['origin']='SYNTHETIC_TEST_ONLY'
    route.fulfill(json=data,headers={'Access-Control-Allow-Origin':'*'})


def login(page):
    page.fill('#mail','fixture@example.invalid')
    page.fill('#pw','mock')
    page.click('#login button')


with sync_playwright() as pw:
    browser=pw.chromium.launch(executable_path=shutil.which('chromium'))
    p=browser.new_page(viewport={'width':360,'height':800},is_mobile=True,has_touch=True)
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
    expect(p.locator('#state')).to_contain_text('Missing SIM evidence correctly blocked')
    assert verified==['STATUS','USE']
    p.select_option('#scenario','1')
    expect(p.locator('#example')).to_contain_text('SIMULATED')
    assert verified==['STATUS','USE']
    mode='WEB'
    p.click('#again')
    p.click('#pair')
    image=Image.open(io.BytesIO(p.locator('canvas').screenshot()))
    assert zxingcpp.read_barcode(image).text=='BL1D:'+qr
    p.click('#logout')
    expect(p.locator('#state')).to_contain_text('signed out')
    assert p.locator('canvas').count()==0 and not pending
    assert p.evaluate('localStorage.length+sessionStorage.length')==0
    print('PASS offline missing key, HMAC denial, scenario isolation, decoded QR, sign-out and no web storage')
    browser.close()
