import { Authenticator } from '../src/index.js'

// Fixed public reference pair. A newly issued challenge has its own nonce and response.
const originalPayload = 'IEX-SIGN-1|demo|PAY|45.12|USD|A-24|0123456789abcdef0123456789abcdef|160'
const secret = Authenticator.secrets().fromBytes(Buffer.from('12345678901234567890123456789012'))
const valid = Authenticator.scan().verify({
    secret,
    originalPayload,
    expectedServiceId: 'demo',
    response: '92618646',
    unixSeconds: 40,
})

if (!valid) {
    throw new Error('The reference operation did not match.')
}
console.log('Scan reference response matched.')
