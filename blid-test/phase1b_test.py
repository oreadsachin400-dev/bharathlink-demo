"""Android-sized UI contract test. No live Auth, fixtures, database or clock changes."""
from pathlib import Path
from shutil import which
from playwright.sync_api import sync_playwright, expect

root = 'http://localhost:3000/phase1b'
base = 'https://fsdusofbpwdrdvgexxyw.supabase.co'
page_file = Path(__file__).with_name('dist')/'phase1b.html'
access = []
calls = []
logout = []
phase = 0


def intercept(route):
    global phase
    r = route.request
    if r.url == root:
        return route.fulfill(path=page_file, content_type='text/html')
    assert r.url.startswith(base+'/')
    path = r.url[len(base):]
    code = 200
    if path == '/auth/v1/token?grant_type=password':
        who = r.post_data_json['email'][0]
        if r.post_data_json['password']=='incorrect':
            return route.fulfill(status=400,json={'error_code':'invalid_credentials','msg':'redacted-detail'},
                                 headers={'Access-Control-Allow-Origin':'*'})
        access.append(who)
        data = {'access_token': 'mock-'+who}
    else:
        who = r.headers['authorization'].split('-')[-1]
        if path == '/auth/v1/logout?scope=local':
            logout.append(who)
            return route.fulfill(status=204, headers={'Access-Control-Allow-Origin': '*'})
        assert path == '/rest/v1/rpc/blid_test_android_phase1b'
        assert list(r.post_data_json)==['p_phase']
        index = r.post_data_json['p_phase']
        calls.append((who,index))
        if index != -1:
            assert phase == index and who == 'ABABABA'[index]
            phase += 1
        data = dict(status='SYNTHETIC_TEST_ONLY',environment='TEST',account=who,phase=phase,
                    server_time='2026-12-14T10:00:00Z',ready='2026-12-15T10:00:00Z',
                    deadline='2026-12-17T10:00:00Z')
    route.fulfill(status=code,json=data,headers={'Access-Control-Allow-Origin':'*'})


with sync_playwright() as pw:
    browser=pw.chromium.launch(executable_path=which('chromium'))
    p=browser.new_page(viewport={'width':360,'height':800},is_mobile=True,has_touch=True)
    p.route('**/*', intercept)
    p.set_default_timeout(4000)

    def login(who):
        p.fill('#mail',who+'@example.invalid')
        p.fill('#pw','mock')
        p.click('#submit')

    p.goto(root)
    login('B')
    expect(p.locator('#summary')).to_contain_text('FAIL')
    assert not any(i>=0 for _,i in calls)
    p.reload()
    login('A')
    expect(p.locator('#title')).to_contain_text('TEST B')
    before=list(calls)
    login('A')
    expect(p.locator('#summary')).to_contain_text('A’s email')
    p.fill('#mail','B@example.invalid')
    p.fill('#pw','incorrect')
    p.click('#submit')
    expect(p.locator('#summary')).to_contain_text('invalid_credentials')
    expect(p.locator('#pw')).to_have_value('')
    expect(p.locator('#submit')).to_have_text('Retry TEST B')
    assert calls==before and access.count('A')==1 and 'A' not in logout
    assert 'redacted-detail' not in p.locator('body').inner_text()
    print('PASS duplicate A prevented, B HTTP 400 handled, A retained, password cleared, no step sent')
    login('B')
    expect(p.locator('#summary')).to_contain_text('Return after')
    expect(p.locator('li b[data-state=PASS]')).to_have_count(12)
    assert phase==6 and [i for _,i in calls if i>=0]==list(range(6))
    assert p.evaluate('document.documentElement.scrollWidth <= innerWidth')
    assert p.evaluate('localStorage.length+sessionStorage.length')==0
    p.reload()
    login('A')
    expect(p.locator('#summary')).to_contain_text('Return after')
    assert calls[-1]==('A',-1) and phase==6
    p.wait_for_timeout(200)
    assert sorted(access)==sorted(logout)
    print('PASS mocked wrong account, actor order, 12 results, wait, resume, logout and mobile width')
    phase=0  # Mock only. Exercise explicit cancellation and sign-in timeout.
    for timeout in [False,True]:
        if timeout:
            p.add_init_script("const wait=window.setTimeout;window.setTimeout=(fn,n,...args)=>wait(fn,n>170000?200:n,...args)")
        p.reload()
        login('A')
        if not timeout: p.click('#cancel')
        expect(p.locator('#summary')).to_contain_text('Sign-in stopped')
        p.wait_for_timeout(200)
        assert sorted(access)==sorted(logout) and phase==0
    print('PASS explicit stop and timeout sign out A without advancing')
    browser.close()
