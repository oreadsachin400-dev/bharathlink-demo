  // Request and status validators adapted from the reviewed 20-TEST web client.
  enrollmentFence(){
    const token=Supabase.accessToken,owner=Supabase.authSubject(),epoch=Supabase._sessionEpoch;
    const check=()=>{
      if(!owner||!token||token!==Supabase.accessToken||owner!==Supabase.authSubject()||
         epoch!==Supabase._sessionEpoch||Supabase.tokenExpMs(token)<=Date.now()||
         (LockSecurity.appLockEnabled()&&!LockSecurity._appUnlocked))throw Error('Session changed or locked.');
    };
    check();return check;
  },
  async enrollmentTrust(){
    const check=this.enrollmentFence();
    const info=await this.rpc('bl20_my_e2ee_trust_status',{});check();
    if(!info||!['activeDeviceCount','verifiedSigningDeviceCount','pendingEnrollmentCount'].every(
       k=>Number.isSafeInteger(info[k])&&info[k]>=0)||info.verifiedSigningDeviceCount>info.activeDeviceCount)
      throw Error('Invalid device status.');
    return info;
  },
  async requestDeviceEnrollment(deviceId,encryptionPublicJwk,signingPublicJwk,label=null){
    if(!Supabase.accessToken)throw new Error('Sign in first.');
    const uuid=/^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
    const validJwk=j=>j&&typeof j==='object'&&!Array.isArray(j)&&j.kty==='EC'&&j.crv==='P-256'
      &&typeof j.x==='string'&&/^[A-Za-z0-9_-]{43}$/.test(j.x)
      &&typeof j.y==='string'&&/^[A-Za-z0-9_-]{43}$/.test(j.y)
      &&!('d' in j)&&Object.keys(j).every(k=>['kty','crv','x','y','key_ops','ext','alg','use'].includes(k))
      &&(!('key_ops' in j)||(Array.isArray(j.key_ops)&&j.key_ops.length===0))
      &&(!('ext' in j)||typeof j.ext==='boolean')
      &&(!('alg' in j)||typeof j.alg==='string')
      &&(!('use' in j)||typeof j.use==='string');
    if(typeof deviceId!=='string'||!uuid.test(deviceId)
      ||!validJwk(encryptionPublicJwk)||!validJwk(signingPublicJwk)
      ||(encryptionPublicJwk.x===signingPublicJwk.x&&encryptionPublicJwk.y===signingPublicJwk.y)
      ||(label!==null&&(typeof label!=='string'||label.length>80)))
      throw new Error('Invalid enrollment request. Two public P-256 keys are required.');
    const check=this.enrollmentFence();
    const trust=await this.enrollmentTrust();check();
    if(trust.statusOnly!==false||trust.deviceApprovalEnabled!==true||trust.releaseState!=='ENABLED'||trust.verifiedSigningDeviceCount<1)
      throw Error('Independent device approval unavailable.');
    const requestId=await this.rpc('request_messaging_device_enrollment',{
      p_device_id:deviceId,p_public_key_jwk:encryptionPublicJwk,
      p_device_label:label,p_signing_public_key_jwk:signingPublicJwk
    });
    check();if(typeof requestId!=='string'||!uuid.test(requestId))
      throw new Error('Invalid enrollment request response.');
    return {requestId,state:'pending',canMessage:false};
  },
  async enrollmentRequestStatus(requestId){
    if(!Supabase.accessToken)throw new Error('Sign in first.');
    if(typeof requestId!=='string'||!/^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(requestId))
      throw new Error('Invalid enrollment request ID.');
    const rows=await this.rpc('get_my_messaging_device_enrollment_status',{p_request_id:requestId});
    if(!Array.isArray(rows)||rows.length!==1)return {state:'not_found',canMessage:false};
    const status=rows[0];
    const valid=['pending','approved','rejected','expired','consumed'];
    if(!status||status.request_id!==requestId||!valid.includes(status.state))throw new Error('Invalid enrollment status response.');
    return {state:status.state,expiresAt:status.expires_at||null,canMessage:false};
  },

  async inspectEnrollment(){
    const check=this.enrollmentFence(),user=Supabase.authSubject();
    const trust=await this.enrollmentTrust();check();
    const local=await this.getLocal(user);check();
    let registered=false,state='No local device registered.';
    if(local){
      if(local.userId!==user||!local.deviceId||!local.privateKey)throw Error('Local device unavailable.');
      const active=await this.rpc('is_my_messaging_device_active',{p_device_id:local.deviceId});check();
      registered=active===true;state=registered?'Registered device found.':'Inactive device. Existing keys retained.';
    }
    if(trust.pendingEnrollmentCount){
      const rows=await this.rpc('get_my_pending_messaging_device_enrollments',{});check();
      if(!Array.isArray(rows))throw Error('Invalid request list.');
      const row=rows.find(r=>r.state==='pending');
      if(!row)throw Error('Refresh status.');
      const status=await this.enrollmentRequestStatus(row.request_id);check();
      const expires=Date.parse(status.expiresAt);
      if(status.state!=='pending'||!Number.isFinite(expires)||expires<=Date.now())throw Error('Stale enrollment.');
      // Only an existing active device can read a pending approval challenge.
      // Display readiness only. Never sign, approve, or trust a queue entry.
      if(local&&trust.verifiedSigningDeviceCount>0&&registered){
        const challenges=await this.rpc('get_my_messaging_device_enrollment_challenge',{p_request_id:row.request_id});check();
        const c=Array.isArray(challenges)&&challenges.length===1&&challenges[0];
        if(!c||c.request_id!==row.request_id||c.proposed_device_id!==row.proposed_device_id||
           c.proposed_device_id===local.deviceId||!c.proposed_device_id||!c.challenge_id||
           c.approval_protocol_version!==1||Date.parse(c.expires_at)!==expires||expires<=Date.now())
          throw Error('Challenge mismatch.');
        const a=c.proposed_public_key_jwk,b=c.proposed_signing_public_key_jwk;
        if(!a||!b||'d' in a||'d' in b||(a.x===b.x&&a.y===b.y))throw Error('Invalid key pair.');
        await Promise.all([this.importPub(a),crypto.subtle.importKey('jwk',b,{name:'ECDSA',namedCurve:'P-256'},false,['verify'])]);check();
      }
      state+=' Pending approval. A request does not authorize messaging.';
    }
    if(!trust.verifiedSigningDeviceCount)state+=' Independent first-device authorization required.';
    if(trust.statusOnly!==false||trust.deviceApprovalEnabled!==true||trust.releaseState!=='ENABLED')
      state+=' TEST approval on hold.';
    return state;
  },
  async activate(){
    const check=this.enrollmentFence(),owner=Supabase.authSubject();
    const me=await Supabase.currentAuthUser();check();
    if(me.id!==owner)throw Error('Session changed.');
    const local=await this.getLocal(owner);check();
    if(!local||local.userId!==owner||!local.privateKey||!local.deviceId)
      throw Error('Messaging locked. Check Linked devices for independent approval.');
    const active=await this.rpc('is_my_messaging_device_active',{p_device_id:local.deviceId});check();
    if(active!==true)throw Error('Device inactive. Existing keys retained.');
    return local;
  },
