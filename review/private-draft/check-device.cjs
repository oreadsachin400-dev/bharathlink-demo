const assert=require('node:assert/strict'),vm=require('node:vm');
const src=require('node:fs').readFileSync(process.argv[2],'utf8');
function method(a,b){const i=src.indexOf(a),j=src.indexOf(b,i);assert(i>0&&j>i);return src.slice(i,j)}
(async()=>{
 const id=crypto.randomUUID(),deviceId=crypto.randomUUID();
 let expiry=NaN,privateKey,checks=0;
 const auth={accessToken:'fixture',authSubject:()=>id,currentAuthUser:async()=>({id}),tokenExpMs:()=>expiry};
 const api=vm.runInNewContext('({'+method('  enrollmentFence(){','  async enrollmentTrust()')+method('  async activate(){','  async importPub(')+'})',
 {Supabase:auth,LockSecurity:{appLockEnabled:()=>false},CryptoKey});
 api.getLocal=async()=>({privateKey,deviceId,userId:id});
 api.rpc=async name=>{assert.equal(name,'is_my_messaging_device_active');checks++;return true};
 for(expiry of [NaN,Infinity,Date.now()-1])await assert.rejects(api.activate(),/Session changed/);
 expiry=Date.now()+60000;
 const ec=async(namedCurve,usage)=>crypto.subtle.generateKey({name:'ECDH',namedCurve},false,[usage]);
 const valid=await ec('P-256','deriveBits');
 for(privateKey of [{},valid.publicKey,(await ec('P-384','deriveBits')).privateKey,(await ec('P-256','deriveKey')).privateKey])
   await assert.rejects(api.activate(),/Messaging locked/);
 assert.equal(checks,0);
 privateKey=valid.privateKey;
 assert.equal((await api.activate()).privateKey,privateKey);
 assert.equal(checks,1);
 console.log('PASS malformed or expired deadline, invalid key class/role/curve/usage, compatible ECDH retains active-device RPC');
})().catch(e=>{console.error(e.message);process.exitCode=1});
