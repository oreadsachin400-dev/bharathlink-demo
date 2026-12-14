// TEST only. No phone entry, identifier lookup, evidence creation or session refresh.
function bindingPanel() {
  let generation = 0;
  const result = h('div',{role:'status'});
  const ref = h('input',{class:'input',autocomplete:'off',maxlength:36,spellcheck:'false'});
  const operation = h('select',{class:'input'},
    ...[['LINK','Link number'],['UNLINK','Unlink number'],['CHANGE','Replace number']]
      .map(([value,label])=>h('option',{value},label)));
  const check = Button('Check mobile bindings',{variant:'secondary',onClick:()=>run('STATUS',null)});
  const apply = Button('Apply TEST approval',{variant:'secondary',onClick:()=>{
    const id=ref.value.trim();
    if (!uuid(id)) { result.textContent='Enter the approval UUID from the TEST operator.'; return; }
    confirmOperation(operation.value,id);
  }});
  const box = h('details',{class:'section'},
    h('summary',null,'Synthetic mobile bindings and recovery'),
    h('p',null,'TEST only. Never enter a real number or OTP. Recovery replaces a binding only.'),
    check,result,
    h('label',null,'Approved operation',operation),
    h('label',null,'TEST approval UUID',ref),apply);
  function uuid(id) {
    return typeof id==='string' && /^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/i.test(id);
  }
  function reset() {
    generation++;
    result.replaceChildren();
    ref.value='';
    operation.selectedIndex=0;
    check.disabled=apply.disabled=false;
  }
  function confirmOperation(action,id) {
    if (window.confirm('Confirm synthetic TEST operation '+action.replaceAll('_',' ')+'?')) run(action,id);
  }
  async function run(action,id) {
    const token=Supabase.accessToken;
    if (!token) { reset(); result.textContent='Sign in with a TEST account first.'; return; }
    const request=++generation;
    result.textContent='Checking TEST session…';
    check.disabled=apply.disabled=true;
    ref.value='';
    try {
      const data=await Supabase.request('/rest/v1/rpc/blid_test_mobile_v1',{
        method:'POST',body:JSON.stringify({p_action:action,p_reference:id}),
        cache:'no-store',redirect:'error',signal:AbortSignal.timeout(10000)
      },false);
      if(request!==generation || !box.isConnected || document.hidden || token!==Supabase.accessToken) return;
      if(data?.environment!=='TEST') throw Error();
      if(action==='STATUS' && data.status==='SYNTHETIC_TEST_ONLY' &&
         Number.isSafeInteger(data.active_count) && data.active_count>=0 &&
         (data.pending_recovery===null || uuid(data.pending_recovery))) {
        result.textContent='Active synthetic bindings · '+data.active_count;
        const rid=data.pending_recovery;
        if(rid) result.append(h('p',null,'Recovery pending. Verify the request with the TEST operator.'),
          Button('Cancel recovery',{onClick:()=>confirmOperation('CANCEL_RECOVERY',rid)}),
          Button('Complete recovery',{onClick:()=>confirmOperation('COMPLETE_RECOVERY',rid)}));
        return;
      }
      const messages=new Map([
        ['APPLIED','Synthetic binding updated.'],
        ['RECOVERY_REQUIRED','The last binding is protected. Contact the TEST recovery operator.'],
        ['PERSON_PROOF_REQUIRED','Independent identity evidence is required.'],
        ['SECURITY_HOLD','The 24-hour recovery hold is active.'],
        ['NUMBER_PROOF_REQUIRED','Fresh proof of new number control is required.'],
        ['CANCELLED','Recovery cancelled.'],
        ['BINDING_RECOVERED','Synthetic binding recovered. Sign-in credentials have not changed.']
      ]);
      result.textContent=messages.get(data.status)||'Unavailable for this session or approval.';
    } catch {
      if(request===generation) result.textContent='Unable to confirm. Check status before retrying.';
    } finally {
      if(request===generation) check.disabled=apply.disabled=false;
    }
  }
  document.addEventListener('visibilitychange',hide);
  function hide() { if(document.hidden) reset(); }
  Lifecycle.add(()=>{ reset(); document.removeEventListener('visibilitychange',hide); });
  return {box,reset};
}
