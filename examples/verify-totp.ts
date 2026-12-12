import { Authenticator } from '../src/index.js'

// RFC 6238, Appendix B. Replace the public test key and fixed time in an application.
const secret = Authenticator.secrets().fromBytes(Buffer.from('12345678901234567890123456789012'))
const match = Authenticator.totp().verify({
    secret,
    code: '46119246',
    unixSeconds: 59,
    lastAcceptedStep: 0n,
})

if (!match) {
    throw new Error('The reference code did not match.')
}
// Atomically record this step with the credential before granting access.
console.log('Matched reference interval', match.matchedStep.toString())
