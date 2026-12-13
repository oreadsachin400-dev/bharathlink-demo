// Review only: submitPending must be a session-bound server gateway.
// No direct database writes or client-side approval.
export function mountRegistration(root, submitPending) {
 const d=root.ownerDocument;
 const form=d.createElement('form');
 const add=(tag,text)=>{const e=d.createElement(tag);e.textContent=text;form.append(e);return e;};
 add('h2','Organisation registration');
 const field=(label,choices)=>{const l=add('label',label+' ');const e=d.createElement(choices?'select':'input');e.required=true;l.append(e);if(choices)for(const [v,t] of choices){const o=d.createElement('option');o.value=v;o.textContent=t;e.append(o);}return e;};
 const name=field('Legal organisation name');name.minLength=2;name.maxLength=180;
 const type=field('Organisation type',[['business','Business'],['msme_small_business','MSME'],['government_department','Government department'],['financial_institution','Financial institution'],['hospital','Hospital'],['education','Education'],['ngo_nonprofit','Nonprofit'],['other','Other']]);
 const evidence=field('Proposed evidence type',[['other_authoritative_source','Authoritative source'],['gstin','GST registration'],['udyam','Udyam'],['government_authority','Government authority'],['shop_trade_license','Trade licence']]);
 add('p','Do not enter document numbers or upload documents here. Submission does not establish verification or calling authority.');
 const button=add('button','Submit application');button.type='submit';
 const status=add('p','');status.setAttribute('role','status');
 let busy=false;
 form.addEventListener('submit',async event=>{event.preventDefault();if(busy)return;const n=name.value.trim();if(n.length<2||n.length>180){status.textContent='Enter a valid legal name.';return;}if(typeof submitPending!=='function'){status.textContent='Registration gateway unavailable.';return;}busy=true;button.disabled=true;try{const r=await submitPending({legalName:n,entityType:type.value,evidenceType:evidence.value});if(r?.status!=='pending'||typeof r.id!=='string'||!r.id)throw Error('Unexpected response');status.textContent='Application submitted — pending independent verification.';form.reset();}catch{status.textContent='Submission not confirmed. Check application status before retrying.';}finally{busy=false;button.disabled=false;}});
 root.replaceChildren(form);
}
