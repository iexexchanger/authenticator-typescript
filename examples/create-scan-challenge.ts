import { Authenticator } from '../src/index.js'

const challenge = Authenticator.scan().forPayment({
    serviceId: 'demo',
    unixSeconds: 40,
    expiresAt: 160,
    amount: '45.1200',
    asset: 'USD',
    recipient: 'A-24',
})

// Retain the original bytes with the pending operation. Never reconstruct the amount from a float.
const originalPayload = challenge.revealPayload()
if (!originalPayload.includes('|PAY|45.1200|USD|')) {
    throw new Error('Unexpected payment format.')
}
console.log('Created a local Scan challenge without executing a payment.')
