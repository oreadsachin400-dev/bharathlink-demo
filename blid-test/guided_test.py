"""Offline contract test. Keep real fixture IDs and credentials out of test data."""
import base64
import hashlib
import json
import re
import shutil
import time
from pathlib import Path
from playwright.sync_api import sync_playwright, expect

origin = 'https://fsdusofbpwdrdvgexxyw.supabase.co'
users = ['11111111-1111-4111-8111-111111111111','22222222-2222-4222-8222-222222222222']
ids = ['33333333-3333-4333-8333-333333333333','44444444-4444-4444-8444-444444444444']
hashes = [hashlib.sha256(s.encode()).hexdigest() for u,b in zip(users,ids) for s in (u,u+'|'+b)]
html = (Path(__file__).parent/'dist/index.html').read_text()
html = re.sub(r'const expected = \["[a-f0-9]{64}".*?\];','const expected = '+json.dumps(hashes)+';',html)
tokens=[]
closed=set()
selectors=[]


def respond(route):
    req=route.request
    if req.url=='http://localhost:3000/':
        return route.fulfill(body=html, content_type='text/html')
    assert req.url.startswith(origin+'/')
    path=req.url[len(origin):]
    code=200
    data={}
    if path.startswith('/auth/v1/token'):
        i=len(tokens)
        claims=dict(iss=origin+'/auth/v1',sub=users[i],is_anonymous=False,exp=int(time.time())+600)
        token='mock.'+base64.urlsafe_b64encode(json.dumps(claims).encode()).decode().rstrip('=')+'.unsigned'
        tokens.append(token)
        data=dict(user=dict(id=users[i]),access_token=token)
    else:
        i=tokens.index(req.headers['authorization'].split()[1])
        if path=='/auth/v1/logout?scope=local':
            closed.add(i)
            code=204
        elif path=='/rest/v1/rpc/blid_test_profile_v2':
            if req.post_data_json:
                selectors.append(req.post_data_json=={'p_user':users[1-i]})
                code,data=404,dict(code='PGRST202')
            elif i in closed and i==1:
                code,data=401,dict(message='JWT expired')
            elif i in closed:
                data=dict(status='NOT_AVAILABLE',blid=None)
            else:
                data=dict(environment='TEST',identity_verified=False,status='SYNTHETIC_TEST_ONLY',blid=ids[i])
        else:
            raise AssertionError(path)
    route.fulfill(status=code,body='' if code==204 else json.dumps(data),
                  headers={'Access-Control-Allow-Origin':'*','Content-Type':'application/json'})


def contrast(page):
    samples = page.locator('.blid-check').evaluate("""root => {
      const rgb = s => s.match(/[0-9.]+/g).map(Number);
      const luminance = rgb => rgb.slice(0,3).reduce((sum,n,i) => {
        const v=n/255;
        return sum+[.2126,.7152,.0722][i]*(v<=.04045?v/12.92:((v+.055)/1.055)**2.4);
      },0);
      return [...root.querySelectorAll('h1,p,label,input,button,li')].filter(el =>
        el.getClientRects().length && (el.textContent || el.tagName==='INPUT')).map(el=>{
        const style=getComputedStyle(el);
        let bg, opacity=1;
        for(let p=el;p;p=p.parentElement){
          const css=getComputedStyle(p);
          opacity*=Number(css.opacity);
          const c=rgb(css.backgroundColor);
          if(!bg && c[3]!==0) bg=c;
        }
        const fg=rgb(style.color);
        const a=luminance(fg), b=luminance(bg);
        return [el.tagName,(Math.max(a,b)+.05)/(Math.min(a,b)+.05),opacity,fg[3]??1,bg[3]??1];
      });
    }""")
    assert samples and all(r>=4.5 and o==f==b==1 for _,r,o,f,b in samples),samples
    print('Minimum measured text contrast', round(min(row[1] for row in samples),2))

with sync_playwright() as pw:
    browser=pw.chromium.launch(executable_path=shutil.which('chromium'))
    p=browser.new_page(viewport={'width':390,'height':844},is_mobile=True,has_touch=True)
    p.route('**/*', respond)
    p.add_init_script('const delay=window.setTimeout;window.setTimeout=(fn,n,...a)=>delay(fn,n>60000?1:n,...a)')
    p.set_default_timeout(3500)
    p.goto('http://localhost:3000/#/blid-check')
    for mode in ['dark','light']:
        p.emulate_media(color_scheme=mode)
        contrast(p)
    for label in 'AB':
        p.get_by_label('TEST email').fill(label+'@example.invalid')
        p.get_by_label('Password').fill('mock-only')
        p.get_by_text('Sign in as '+label,exact=True).click()
        expect(p.locator('ol')).to_contain_text(label+' • Own mapping and profile passed')
    expect(p.locator('body')).to_contain_text('All signed checks passed')
    contrast(p)
    assert selectors==[True,True] and closed=={0,1}
    assert p.evaluate('localStorage.length+sessionStorage.length')==0
    print('PASS offline guided A/B, actual profile component, selectors, logout, expiry UI, no web storage')
    browser.close()
