// Review-only UI. No registration or approval network operations.
import {deviceRegistrationStatus} from './device-registration-boundary.mjs';
export function renderDeviceStatus(element, rawIdentityStatus) {
 const status=deviceRegistrationStatus(rawIdentityStatus);
 element.textContent=status.state==='IDENTITY_PROVIDER_PENDING'
   ? 'Device registration unavailable — authorised identity verification pending.'
   : 'Device registration unavailable — security hold.';
 return status;
}
