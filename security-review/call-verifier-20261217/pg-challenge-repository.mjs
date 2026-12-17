// Server-only. Pool credentials must belong to a trusted backend, never a client.
const uuid=/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const noncePattern=/^[A-Za-z0-9_-]{43}$/;
export function createPgChallengeRepository(pool){
 return async ({nonce,account,session})=>{
  if(!noncePattern.test(nonce||'')||!uuid.test(account||'')||!uuid.test(session||''))return null;
  const client=await pool.connect();
  try{
   await client.query('BEGIN READ ONLY');
   const identity=await client.query('select current_database() db, session_user as owner');
   if(identity.rows[0]?.db!=='target_fixture'||identity.rows[0]?.owner!=='postgres')throw Error('unexpected database identity');
   await client.query('SET LOCAL ROLE blid_bootstrap_verifier_candidate');
   const result=await client.query('select * from blid_call_test.read_approved_challenge_candidate($1,$2::uuid,$3::uuid)',[nonce,account,session]);
   await client.query('COMMIT');
   return result.rows[0]??null;
  }catch(error){try{await client.query('ROLLBACK')}catch{}throw error}
  finally{client.release()}
 };
}
