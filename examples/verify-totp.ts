import { Authenticator } from '../src/index.js'

const auth = new Authenticator()

/*
 * RFC 6238 Appendix B uses a public SHA-256 key at Unix second 59.
 * In a service, read both the key and the previous step from the selected
 * device record. Preserve a previous acceptance at step zero.
 */
const secret = auth.secrets.fromBase32('GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZA')
const submission = { secret, code: '46119246', unixSeconds: 59n }
const match = auth.totp.verify({ ...submission, lastAcceptedStep: 0n })

if (match === null || match.matchedStep !== 1n) {
    throw new Error('The RFC 6238 reference did not match the expected step.')
}

/*
 * Model a later request after the application recorded the first match.
 * Use an atomic conditional update before granting access in a service.
 * Concurrent verifications can otherwise observe the same previous step.
 */
const repeated = auth.totp.verify({ ...submission, lastAcceptedStep: match.matchedStep })

if (repeated !== null) {
    throw new Error('A previously accepted step matched again.')
}

console.log('TOTP matched at step 1 and was rejected with updated history.')
