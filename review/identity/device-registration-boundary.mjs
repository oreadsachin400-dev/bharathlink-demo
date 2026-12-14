// Review-only presentation boundary. Never grants trust or calls approval APIs.
export function deviceRegistrationStatus(identityStatus) {
  const pending = identityStatus?.schema_version === 1 &&
    identityStatus.environment === 'TEST' &&
    identityStatus.identity_state === 'NOT_ISSUED' &&
    identityStatus.blid === null &&
    identityStatus.person_verified === false;
  return Object.freeze({
    state: pending ? 'IDENTITY_PROVIDER_PENDING' : 'SECURITY_HOLD',
    canRequestRegistration: false,
    canApproveDevice: false,
    deviceTrusted: false,
    e2eeReady: false
  });
}
