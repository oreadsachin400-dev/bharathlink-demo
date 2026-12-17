import hashlib, json, os, re, secrets, time, urllib.request as req, urllib.error as err
from pathlib import Path
from urllib.parse import urlsplit
domain='lighthearted-cranachan-fa6511.netlify.app'
published='6adee50ef14e46b9effd1afc'
expected='cb9e048658422dae155f93c740253374317290c239aa0bece56e14be3231f2e5'
class NoRedirect(req.HTTPRedirectHandler):
    def redirect_request(self,*args): return None
client=req.build_opener(NoRedirect)
def api(path,body=None,method='GET'):
    headers={'Authorization':'Bearer '+os.environ['NETLIFY_AUTH_TOKEN']}
    if method=='POST':
        assert path=='sites/'+sid+'/deploys' and body['draft'] is True
        headers['Content-Type']='application/json'
        body=json.dumps(body).encode()
    elif method=='PUT':
        assert re.fullmatch('deploys/[a-f0-9]{24}/files/index.html',path)
        headers['Content-Type']='application/octet-stream'
    else: assert method=='GET' and body is None
    request=req.Request('https://api.netlify.com/api/v1/'+path,data=body,headers=headers,method=method)
    with client.open(request,timeout=35) as r:
        if method!='PUT': return json.load(r)
def live():
    s=api('sites/'+domain)
    assert s['name']==domain.split('.')[0] and s['ssl_url']=='https://'+domain
    assert s['published_deploy']['id']==published
    assert re.fullmatch('[a-f0-9-]{36}',s['id'])
    return s
def denied(url,marker):
    for path in ['/', '/index.html', '/?probe='+secrets.token_hex(8)]:
        request=req.Request(url+path,headers={'Cache-Control':'no-cache','Accept':'text/html'})
        try: response=client.open(request,timeout=20)
        except err.HTTPError as exc: response=exc
        with response as r:
            code=r.status
            data=r.read(4000000)
            dest=urlsplit(r.headers.get('Location',''))
            print('anonymous',path.split('?')[0],code,flush=True)
            assert marker not in data and b'blid_test_profile_v2' not in data and b'BharathLink_Manage_Channels' not in data
            login=(code in (301,302,303,307,308) and dest.scheme=='https' and
                   dest.hostname in ('app.netlify.com','api.netlify.com','auth.netlify.com') and
                   re.search('login|authorize|auth|sso|access',dest.path.lower()))
            assert login or (code in (401,403) and ('netlify' in r.headers.get('Server','').lower() or r.headers.get('x-nf-request-id'))), 'No conclusive Netlify access denial'
def draft(data,marker):
    assert live()['id']==sid
    digest=hashlib.sha1(data).hexdigest()
    d=api('sites/'+sid+'/deploys',{'draft':True,'files':{'/index.html':digest}},'POST')
    did=d['id']
    assert re.fullmatch('[a-f0-9]{24}',did) and did!=published
    def validate(obj):
        assert obj['id']==did and obj['site_id']==sid and obj['draft'] is True and not obj.get('published_at')
    validate(d)
    assert set(d['required'])<={digest}
    if d['required']: api('deploys/'+did+'/files/index.html',data,'PUT')
    for _ in range(25):
        d=api('deploys/'+did)
        validate(d)
        if d['state']=='ready': break
        assert d['state'] not in ('error','failed')
        time.sleep(2)
    assert d['state']=='ready'
    url='https://'+did+'--'+domain
    assert d['deploy_ssl_url'].rstrip('/')==url
    assert live()['id']==sid
    denied(url,marker)
    print('PASS private draft',did,flush=True)
    return url
if __name__=='__main__':
    if not __debug__: raise RuntimeError('Assertions required')
    html=Path('index.html').read_bytes()
    assert hashlib.sha256(html).hexdigest()==expected
    sid=live()['id']
    marker=secrets.token_hex(32).encode()
    draft(marker,marker)
    candidate=draft(html,marker)
    assert live()['id']==sid
    print('Public deploy unchanged. TEST owner URL',candidate)
