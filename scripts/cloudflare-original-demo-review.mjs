#!/usr/bin/env node
// ORIGINAL DEMO hosting migration review. No network, no database writes,
// no deployment, no key/session copying. Do not run wrangler on repository root.
import {readFileSync} from 'node:fs';
import {createHash} from 'node:crypto';
import assert from 'node:assert/strict';
const EXPECTED_DEMO='lhaiwfdzynssgxmtlytl';
const EXPECTED_TEST='fsdusofbpwdrdvgexxyw';
const pinned={
 'index.html':'f69843734709bf1205435efaad1fc7fb3c62daad',
 'bharatmail-sw.js':'9823ef81e413cdfc98b24f30fac036a13316050d'
};
const blobHash=b=>createHash('sha1').update('blob '+b.length+'\0').update(b).digest('hex');
function inspect(html){
 const urls=[...new Set([...html.matchAll(/https:\/\/([a-z0-9]+)\.supabase\.co\b/g)].map(m=>m[1]))];
 const rpcs=[...new Set([...html.matchAll(/(?:\.rpc|\brpc)\s*\(\s*['"]([A-Za-z][A-Za-z_0-9]*)['"]/g)].map(m=>m[1]))];
 return {onlyOriginalDemo:urls.length===1&&urls[0]===EXPECTED_DEMO,containsTestRef:html.includes(EXPECTED_TEST),rpcNames:rpcs.length,hasNativeBridge:html.includes('BLNativeSession')};
}
if(process.argv.includes('--self-test')){
 const a='https://'+EXPECTED_DEMO+'.supabase.co';
 const b='https://'+EXPECTED_TEST+'.supabase.co';
 assert.equal(inspect(a).onlyOriginalDemo,true);
 assert.equal(inspect(b).onlyOriginalDemo,false);
 assert.equal(inspect(a+' '+b).onlyOriginalDemo,false);
 assert.equal(inspect('').onlyOriginalDemo,false);
 assert.equal(inspect(a+' rpc("one"); rpc("one"); rpc("two")').rpcNames,2);
 assert.equal(inspect(a+' BLNativeSession').hasNativeBridge,true);
 assert.equal(blobHash(Buffer.from('test')), '30d74d258442c7c65512eafab474568dd706c430');
 console.log('7/7 offline guard assertions PASS');
} else {
 const bytes=Object.fromEntries(Object.keys(pinned).map(p=>[p,readFileSync(new URL('../'+p,import.meta.url))]));
 const hashesMatch=Object.entries(pinned).every(([p,sha])=>blobHash(bytes[p])===sha);
 const findings=inspect(bytes['index.html'].toString('utf8'));
 console.log(JSON.stringify({status:'REVIEW_ONLY_SECURITY_HOLD',hashesMatch,...findings,
  sourceAllowlist:Object.keys(pinned),sourceCommit:'55bca45ebff8ef8b7f9fbae903af44a647d3ba7e',
  blockers:['Review current authentication redirects and CSP/network allowlist on new origin','Preserve old browser/Android private E2EE keys; new origin cannot inherit IndexedDB','Verify source/API signatures, grants/RLS, device enrollment, notifications and two-phone behaviour','Independent review and explicit release approval'],
  note:'No files staged for deployment. Original DEMO and TEST remain distinct.'},null,2));
 // Intentionally always refuse release. No environment variable or CLI override.
 process.exitCode=2;
}
