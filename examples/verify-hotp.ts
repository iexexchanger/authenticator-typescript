import { Authenticator } from '../src/index.js'

const secret = Authenticator.secrets().fromBase32('GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ')
const expectedCounter = 3n
const match = Authenticator.hotp().verify({ secret, code: '254676', expectedCounter, lookAhead: 2 })

if (!match || match.nextCounter !== 6n) {
    throw new Error('Unexpected HOTP resynchronization result.')
}
// Advance only if the application still holds the same expected counter.
console.log('Next reference counter', match.nextCounter.toString())
