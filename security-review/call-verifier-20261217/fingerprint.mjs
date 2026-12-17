// BL-DEV-20261217-031: isolated review primitive; not an authorization gateway.
// Canonical field order matches the existing Calling SQL candidate.
export async function callingFingerprint(jwk, subtle = crypto.subtle) {
  if (!jwk || typeof jwk !== 'object' || Array.isArray(jwk) ||
      jwk.kty !== 'EC' || jwk.crv !== 'P-256' || Object.hasOwn(jwk, 'd') ||
      typeof jwk.x !== 'string' || typeof jwk.y !== 'string' ||
      !/^[A-Za-z0-9_-]{43}$/.test(jwk.x) || !/^[A-Za-z0-9_-]{43}$/.test(jwk.y))
    throw new Error('Invalid public key');
  const canonical = {crv:'P-256',kty:'EC',x:jwk.x,y:jwk.y};
  // Import validates the curve point; reject noncanonical coordinate encodings.
  const key = await subtle.importKey('jwk', canonical,
    {name:'ECDSA',namedCurve:'P-256'}, true, ['verify']);
  const exported = await subtle.exportKey('jwk', key);
  if (exported.x !== canonical.x || exported.y !== canonical.y)
    throw new Error('Noncanonical public key');
  const digest = new Uint8Array(await subtle.digest('SHA-256',
    new TextEncoder().encode(JSON.stringify(canonical))));
  return btoa(String.fromCharCode(...digest)).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'');
}
