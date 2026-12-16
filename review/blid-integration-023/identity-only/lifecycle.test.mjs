import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';
import vm from 'node:vm';
import {webcrypto} from 'node:crypto';
import {renderProfile} from './profile.mjs';
const source=(await readFile(new URL('./checkpoint-v6.js',import.meta.url),'utf8')).replace("import {renderProfile} from './profile.mjs';",'');
const ids=new Map();
function el(id){if(!ids.has(id))ids.set(id,{textContent:'',value:'',hidden:false,disabled:false,handlers:{},addEventListener(n,f){this.handlers[n]=f},reset(){},replaceChildren(){}});return ids.get(id)}
let account=0, requests=[], fail=false, hold=null;
const uuid=n=>'00000000-0000-4000-8000-'+String(n).padStart(12,'0');
const status={schema_version:1,environment:'TEST',identity_state:'NOT_ISSUED',blid:null,person_verified:false};
const ctx={renderProfile,location:{protocol:'https:',hostname:'bharathlink-blid-identity-review.oreadsachin400.workers.dev',port:''},document:{getElementById:el,querySelector:()=>el('example')},window:{addEventListener(){}},crypto:webcrypto,TextEncoder,AbortSignal,setTimeout:()=>1,clearTimeout(){},fetch:async(url,opt)=>{
 const path=new URL(url).pathname;requests.push(path);
 assert.equal(new URL(url).hostname,'fsdusofbpwdrdvgexxyw.supabase.co');
 let data;
 if(path.includes('/token')){account++;data={access_token:'fictional-'+account,user:{id:uuid(account),is_anonymous:false},expires_in:300}}
 else if(path.includes('/logout'))return {ok:true,status:204};
 else {assert.equal(opt.headers.Authorization,'Bearer fictional-'+account);
 if(path.endsWith('get_my_identity_ids'))data=[{display_name:'Synthetic '+account}];
 else if(path.endsWith('get_my_blid_status_v1'))data=status;
 else if(path.endsWith('get_my_recovery_readiness_v1'))data={environment:'TEST',recoveryEnabled:false};
 else if(path.endsWith('blid_test_profile_v2')){data={environment:'TEST',identity_verified:false,status:'SYNTHETIC_TEST_ONLY',blid:uuid(account)};if(hold)await hold;if(fail)return {ok:false,status:403};}
 else throw Error('Unexpected request '+path);}
 return {ok:true,status:200,json:async()=>data};
}};
vm.runInNewContext(source,ctx);
const login=()=>{el('email').value='synthetic@example.invalid';el('password').value='fictional';return el('form').handlers.submit({preventDefault(){}})};
await login();assert.match(el('blidReview').textContent,new RegExp(uuid(1)));assert.equal(el('profile').hidden,false);assert.equal(el('password').value,'');console.log('PASS A login and password clear');
await el('signout').handlers.click();assert.equal(el('profile').hidden,true);assert.ok(!el('blidReview').textContent.includes(uuid(1)));console.log('PASS logout clears A');
await login();assert.match(el('blidReview').textContent,new RegExp(uuid(2)));assert.ok(!el('blidReview').textContent.includes(uuid(1)));console.log('PASS B separate display');
let release;hold=new Promise(r=>release=r);const pending=el('refresh').handlers.click();await el('signout').handlers.click();release();await pending;hold=null;assert.equal(el('profile').hidden,true);assert.ok(!el('blidReview').textContent.includes(uuid(2)));console.log('PASS stale refresh after logout');
fail=true;await login();assert.equal(el('profile').hidden,true);assert.match(el('status').textContent,/failed/);console.log('PASS API denial fails closed');
assert.ok(requests.every(p=>/token|logout|get_my_identity_ids|get_my_blid_status_v1|get_my_recovery_readiness_v1|blid_test_profile_v2/.test(p)));console.log('PASS no mutation RPC invoked');
