import {readFileSync} from 'node:fs';
import {runInNewContext,Script} from 'node:vm';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
const html=readFileSync(process.argv[2],'utf8'),js=html.split('<script>')[1].split('</script>')[0];
new Script(js);
assert(html.includes('sha256-'+createHash('sha256').update(js.replace(/\r\n?/g,'\n')).digest('base64')));
const start=js.indexOf('  async inspectEnrollment(){');
const client=runInNewContext('({'+js.slice(start,js.indexOf('  async activate(){',start))+'})',{Supabase:{authSubject:()=>'owner'}});
const enabled={statusOnly:false,deviceApprovalEnabled:true,releaseState:'ENABLED',pendingEnrollmentCount:1,verifiedSigningDeviceCount:1};
let reads=0;
Object.assign(client,{enrollmentFence:()=>()=>{},getLocal:async()=>({userId:'owner',deviceId:'old',privateKey:true}),
 enrollmentRequestStatus:async()=>({state:'pending',expiresAt:new Date(Date.now()+60000).toISOString()}),
 rpc:async name=>{
  if(name==='is_my_messaging_device_active')return true;
  if(name==='get_my_pending_messaging_device_enrollments')return [{state:'pending',request_id:'r'}];
  if(name==='get_my_messaging_device_enrollment_challenge'){reads++;throw Error('challenge boundary')}
  throw Error('Unexpected RPC')
 }});
for(const change of [{statusOnly:true},{deviceApprovalEnabled:false},{releaseState:'SECURITY_HOLD'}, {releaseState:undefined}]){
 client.enrollmentTrust=async()=>({...enabled,...change});
 assert.match(await client.inspectEnrollment(),/on hold/);
 assert.equal(reads,0);
}
client.enrollmentTrust=async()=>enabled;
await assert.rejects(client.inspectEnrollment(),/challenge boundary/);
assert.equal(reads,1);
console.log('PASS four independent hold conditions, enabled path reaches challenge boundary only');
