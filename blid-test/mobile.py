"""Offline mobile regression. Intercept every request, including Auth."""
import base64
import json
import shutil
import time
from pathlib import Path
from playwright.sync_api import sync_playwright, expect

origin = "https://fsdusofbpwdrdvgexxyw.supabase.co"
user = "00000000-0000-4000-8000-000000000001"
blid = "00000000-0000-4000-8000-000000000002"
claims = dict(sub=user, exp=int(time.time())+600, iss=origin+"/auth/v1")
token = "mock."+base64.urlsafe_b64encode(json.dumps(claims).encode()).decode().rstrip("=")+".unsigned"
mapped = dict(environment="TEST", identity_verified=False, status="SYNTHETIC_TEST_ONLY", blid=blid)
responses = [mapped, dict(mapped, identity_verified=True), dict(mapped, environment="OTHER"),
             dict(mapped, status="NOT_AVAILABLE", blid=None), None, mapped, mapped]
mobile_calls = []
ticket = '00000000-0000-4000-8000-000000000003'
calls = []
errors = []


def mock(route):
    req = route.request
    if req.url == "http://localhost:8123/":
        return route.fulfill(path=Path(__file__).parent/"dist/index.html", content_type="text/html")
    if not req.url.startswith(origin+"/"):
        errors.append(req.url.split("?")[0])
        return route.abort()
    path = req.url[len(origin):].split("?")[0]
    data = []
    code = 200
    if path == "/auth/v1/token":
        data = dict(access_token=token)
    elif path == "/auth/v1/logout":
        assert req.url.endswith("?scope=local") and req.method == "POST"
        assert req.headers["authorization"] == "Bearer "+token
    elif path == "/rest/v1/profiles":
        assert req.method == "GET"
        data = [dict(user_id=user, display_name="Fixture")]
    elif path == "/rest/v1/rpc/blid_test_mobile_v1":
        assert req.method=='POST' and req.headers['authorization']=='Bearer '+token
        payload=req.post_data_json
        mobile_calls.append(payload)
        data=dict(environment='TEST',status='NOT_AVAILABLE')
        if payload['p_action']=='STATUS':
            data.update(status='SYNTHETIC_TEST_ONLY',active_count=1,pending_recovery=ticket)
        if payload['p_action']=='UNLINK':
            data.update(status='RECOVERY_REQUIRED')
        if payload['p_action']=='COMPLETE_RECOVERY':
            data.update(status='SECURITY_HOLD')
    elif path == "/rest/v1/rpc/blid_test_profile_v2":
        calls.append((req.method, req.post_data, req.headers.get("authorization") == "Bearer "+token))
        data = responses.pop(0)
        if data is None:
            code = 401
    return route.fulfill(json=data, status=code, headers={"Access-Control-Allow-Origin": "*"})


with sync_playwright() as pw:
    browser = pw.chromium.launch(executable_path=shutil.which("chromium"))
    page = browser.new_page(viewport={"width":390,"height":844}, is_mobile=True, has_touch=True,
                            service_workers="block")
    page.set_default_timeout(4000)
    page.on("pageerror", lambda e: errors.append(str(e)))
    page.route("**/*", mock)
    page.goto("http://localhost:8123/")

    def click(name):
        page.get_by_role("button", name=name, exact=True).click()

    click("Get started")
    page.fill("#mobile", "9000000000")
    click("Continue with mobile number")
    page.fill("#otp", page.inner_text("#dev-otp"))
    click("Verify code")
    page.fill("#displayname", "Fixture")
    page.check("input[value=adult]")
    click("Continue")
    click("Continue")
    click("Go to Home")
    page.wait_for_url("**/#/home")
    page.evaluate("location.hash='/identity'")
    page.locator("#identity-details summary").first.click()
    action = "Check my TEST BLID"
    click(action)
    assert not calls
    click("Phase 1B test login")
    page.fill("#test-email", "fixture@example.invalid")
    page.fill("#test-password", "mock-only")
    click("Sign in & test Supabase")
    body = page.locator("body")
    page.on('dialog', lambda d:d.accept())
    page.get_by_text('Synthetic mobile bindings and recovery',exact=True).click()
    click('Check mobile bindings')
    expect(body).to_contain_text('Active synthetic bindings · 1')
    click('Complete recovery')
    expect(body).to_contain_text('24-hour recovery hold')
    page.get_by_label('Approved operation').select_option('UNLINK')
    page.get_by_label('TEST approval UUID').fill(ticket)
    click('Apply TEST approval')
    expect(body).to_contain_text('last binding is protected')
    assert mobile_calls==[dict(p_action=a,p_reference=r) for a,r in
        [('STATUS',None),('COMPLETE_RECOVERY',ticket),('UNLINK',ticket)]]
    print('PASS mocked binding status, recovery hold, last-binding protection')
    for expected in [blid, "BLID unavailable", "BLID unavailable", "No mapping available",
                     "BLID unavailable", blid]:
        click(action)
        expect(body).to_contain_text(expected)
        if expected != blid:
            expect(body).not_to_contain_text(blid)
    assert blid not in page.evaluate("JSON.stringify([localStorage,sessionStorage])")
    page.evaluate("dispatchEvent(new Event('pagehide'))")
    expect(body).not_to_contain_text(blid)
    click(action)
    expect(body).to_contain_text(blid)
    click("Sign out test session")
    expect(body).not_to_contain_text(blid)
    expect(body).to_contain_text("TEST session signed out.")
    assert calls == [("POST", "{}", True)]*7 and not responses, calls
    assert not errors, errors
    print("PASS mobile profile, TEST origin, signed-out guard, RPC shape, synthetic display, invalid responses, isolation")
    browser.close()
