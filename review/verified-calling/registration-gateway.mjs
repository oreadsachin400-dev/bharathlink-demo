// Review only: RPC must be installed and independently tested before enabling.
import {mountRegistration} from './registration-form.mjs';
export function connectRegistration(root, client) {
 return mountRegistration(root, async ({legalName,entityType,evidenceType})=>{
  const {data:sessionData,error:sessionError}=await client.auth.getSession();
  if(sessionError||!sessionData?.session?.user?.id) throw Error('Sign in required');
  const userId=sessionData.session.user.id;
  const {data,error}=await client.rpc('submit_organization_pending',{p_name:legalName,p_type:entityType,p_evidence_type:evidenceType});
  if(error)throw Error('Submission not confirmed');
  const {data:current,error:currentError}=await client.auth.getSession();
  if(currentError||current?.session?.user?.id!==userId)throw Error('Session changed');
  if(typeof data!=='string'||!/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(data))throw Error('Invalid response');
  return {id:data,status:'pending'};
 });
}
