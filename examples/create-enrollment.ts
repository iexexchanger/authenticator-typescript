import { Authenticator } from '../src/index.js'

const totp = Authenticator.totp()
const registration = totp.enroll({ issuer: 'Example', accountName: 'demo@example.test' })

// The display and storage adapters in a real application receive these through separate protected paths.
const manualKey = registration.secret.revealBase32()
const setupLink = registration.uri.reveal()
if (!setupLink.startsWith('otpauth://totp/') || manualKey.length !== 52) {
    throw new Error('Unexpected enrollment format.')
}
console.log('Enrollment prepared for', registration.profile.digits, 'digits.')
