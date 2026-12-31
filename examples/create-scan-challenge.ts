import { Authenticator } from '../src/index.js'

const auth = new Authenticator()

/*
 * Read the service ID from the selected Scan registration. Sample the
 * server clock once at issuance and set an expiry within 120 seconds.
 * Preserve the original decimal spelling throughout the operation.
 */
const issuedAt = 1_700_000_000n
const challenge = auth.scan.forPayment({
    serviceId: 'demo',
    unixSeconds: issuedAt,
    expiresAt: issuedAt + 90n,
    amount: '45.1200',
    asset: 'USD',
    recipient: 'A-24',
})

/*
 * Save the original bytes with the pending operation before displaying
 * the challenge. Each call to forPayment() introduces a fresh nonce.
 * Reuse this exact challenge when redisplaying the pending request.
 */
const originalPayload = challenge.revealPayload()

if (!originalPayload.startsWith('IEX-SIGN-1|demo|PAY|45.1200|USD|A-24|')) {
    throw new Error('The payment fields changed during issuance.')
}

console.log('Prepared a Scan payment challenge with the original decimal precision.')
