"""Mobile smoke test against the running preview and live TEST API, no login."""
from playwright.sync_api import sync_playwright
from shutil import which

with sync_playwright() as pw:
    browser = pw.chromium.launch(executable_path=which("chromium"))
    page = browser.new_page(viewport={"width":390,"height":844}, is_mobile=True, has_touch=True)
    errors = []
    page.on("requestfailed", lambda r: print(r.failure))
    page.on("pageerror", lambda err: errors.append(str(err)))
    with page.expect_response("**/auth/v1/health", timeout=8000) as health:
        page.goto("http://127.0.0.1:3000/")
    assert health.value.status == 200
    page.get_by_text("BharathLink TEST · Synthetic identities only").wait_for(timeout=5000)
    page.get_by_role("button", name="Get started").click()
    page.locator("#mobile").wait_for(timeout=5000)
    results = page.evaluate("""async () => {
      const key = document.querySelector('script:not([src])').textContent
        .match(/SUPABASE_PUBLISHABLE_KEY: '([^']+)'/)[1];
      const results = [];
      for (const token of [null,'invalid']) {
        const headers = {apikey:key, 'Content-Type':'application/json'};
        if(token) headers.Authorization = 'Bearer '+token;
        const res = await fetch('https://fsdusofbpwdrdvgexxyw.supabase.co/rest/v1/rpc/blid_test_profile_v2',
          {headers,method:'POST',body:'{}',redirect:'error'});
        results.push([res.status,(await res.json()).code]);
      }
      return results;
    }""")
    assert results == [[401, '42501'], [401, 'PGRST301']], results
    assert not errors, errors
    print('PASS mobile TEST preview and live anonymous + invalid JWT denial', results)
    browser.close()
