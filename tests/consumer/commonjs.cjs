const assert = require('node:assert/strict')
const { createRequire } = require('node:module')
const sdkRequire = createRequire(require.resolve('@iexexchanger/authenticator'))
const idna = sdkRequire.resolve('tr46')
const { Authenticator } = require('@iexexchanger/authenticator')

/*
 * CommonJS must resolve the same package root as ESM on Node 24.
 * A public RFC 4226 vector also checks counter zero and an exact bigint
 * successor without provisioning a new secret on the consumer's machine.
 */
const auth = new Authenticator()
const secret = auth.secrets.fromBase32('GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ')
const match = auth.hotp.verify({
    secret,
    code: '755224',
    expectedCounter: 0,
})

assert.deepEqual(match, { matchedCounter: 0n, nextCounter: 1n })

/*
 * Keep the internationalization tables out of a verifier-only worker.
 * Once the same application supplies a host hint, the normalizer must be
 * loaded from the installed SDK's dependencies and process the full name.
 */
assert.ok(!require.cache[idna], 'A simple counter comparison loaded the IDNA tables.')
const pending = auth.scan.enroll('demo', 'shop.مثال')
assert.equal(pending.searchDomain, 'shop.xn--mgbh0fb')
assert.ok(require.cache[idna])
