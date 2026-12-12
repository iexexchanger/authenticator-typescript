const assert = require('node:assert/strict')
const { Authenticator } = require('@iexexchanger/authenticator')

const secret = Authenticator.secrets().fromBase32('GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ')
const match = Authenticator.hotp().verify({
    secret,
    code: '755224',
    expectedCounter: 0,
})

assert.deepEqual(match, { matchedCounter: 0n, nextCounter: 1n })
