import hashlib, json, os, re, secrets, time, urllib.request as req, urllib.error as err
from pathlib import Path
from urllib.parse import urlsplit
domain='lighthearted-cranachan-fa6511.netlify.app'
published='6adee50ef14e46b9effd1afc'
expected='e6f0e8f3d9b11e2bd5174a25d14f3aa124f709a41ae1ab513f842a3937e949e3'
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
        if path.endswith('/files/index.html?raw=true'):
            return r.read(4000000)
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
def identity(obj,did):
    assert re.fullmatch('[a-f0-9]{24}',did) and did!=published
    assert obj['id']==did and obj['site_id']==sid
    assert obj.get('published_at') is None
    assert 'draft' not in obj or obj['draft'] is True
    assert obj.get('context') in (None,'draft','deploy-preview','dev')

def metadata(did):
    obj=api('deploys/'+did)
    print('GET deploy',did,'state',obj.get('state'),'context',obj.get('context'),
          'draft',obj.get('draft','omitted'),'publication', 'missing' if 'published_at' not in obj else ('none' if obj['published_at'] is None else 'published'))
    identity(obj,did)
    # An absent flag is never a positive signal. Require independent preview
    # classification with explicit null publication in that case.
    if 'draft' not in obj:
        assert obj.get('context') in ('draft','deploy-preview') and 'published_at' in obj, 'Draft status inconclusive'
    assert live()['id']==sid
    return obj

def inspect_previous():
    from datetime import datetime, timezone
    # Failed job 154640423217 returned the marker ID at 20:23:01 UTC,
    # before uploading its random content. Never modify that deployment.
    when=datetime(2026,12,17,20,23,1,tzinfo=timezone.utc)
    recent=api('sites/'+sid+'/deploys?per_page=100')
    hits=[r['id'] for r in recent if r['id']!=published and
          abs((datetime.fromisoformat(r['created_at'].replace('Z','+00:00'))-when).total_seconds())<=10]
    print('Published ID verified',published,'prior marker time matches',len(hits))
    assert len(hits)==1, 'Prior marker attribution ambiguous'
    old=metadata(hits[0])
    assert old['state'] in ('preparing','prepared','uploading','error','failed','canceled','cancelled'), 'Review unexpected prior marker state'

def draft(data,marker):
    assert live()['id']==sid
    digest=hashlib.sha1(data).hexdigest()
    d=api('sites/'+sid+'/deploys',{'draft':True,'files':{'/index.html':digest}},'POST')
    did=d['id']
    assert re.fullmatch('[a-f0-9]{24}',did) and did!=published
    identity(d,did)
    metadata(did)
    assert set(d['required'])<={digest}
    if d['required']: api('deploys/'+did+'/files/index.html',data,'PUT')
    for _ in range(25):
        d=metadata(did)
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
    prior='6b2534ecb364a36b8c28f6f3'
    def check_previous():
        for deploy,sha in [(prior,'f66a892916970840e70508c6482257642a9f05430e6c0c93fd995d514aef763c'),('6b2462cbcea33f796040893c','4abc9e68bc1a7bf31f737920cf5498258f689bd18b01ed272d869672fe62b7f5')]:
            assert metadata(deploy)['state']=='ready'
            assert hashlib.sha256(api('deploys/'+deploy+'/files/index.html?raw=true')).hexdigest()==sha
        print('Prior private artifacts unchanged')
    check_previous()
    assert metadata(prior)['state']=='ready'
    denied('https://'+prior+'--'+domain,b'bl20_my_e2ee_trust_status')
    marker=secrets.token_hex(32).encode()
    draft(marker,marker)
    candidate=draft(html,marker)
    did=urlsplit(candidate).hostname.split('--')[0]
    assert did!=prior and metadata(did)['state']=='ready'
    remote=api('deploys/'+did+'/files/index.html?raw=true')
    assert remote==html and hashlib.sha256(remote).hexdigest()==expected
    print('PASS exact deploy readback SHA256',expected)
    assert metadata(prior)['state']=='ready'
    check_previous()
    print('Prior draft retained. Published ID verified',published)
    assert live()['id']==sid
    print('Public deploy unchanged. TEST owner URL',candidate)
