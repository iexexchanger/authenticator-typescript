import { Authenticator } from '../src/index.js'

const auth = new Authenticator()

/*
 * Issue once per device. Show the manual key or render pending.uri from
 * this registration. Another enroll() call would create a different key.
 * The hostname is an optional hint for searching in the iEX app.
 */
const pending = auth.totp.enroll({
    issuer: 'Example',
    accountName: 'demo@example.test',
    searchDomain: 'login.example.test',
})

/*
 * Simulate manual entry on a second device. In a live flow the service
 * receives the code from that device and samples its own clock at receipt.
 * These two sides share a fixed time only to keep the example repeatable.
 */
const manualKey = pending.secret.revealBase32()
const deviceKey = auth.secrets.fromBase32(manualKey)
const unixSeconds = 1_700_000_000n
const display = auth.totp.generate({ secret: deviceKey, unixSeconds })

const proof = auth.totp.verify({
    secret: pending.secret,
    code: display.code.reveal(),
    unixSeconds,
})

if (proof === null || proof.matchedStep !== display.timeStep) {
    throw new Error('The simulated device failed its first check.')
}

/*
 * The application must activate the credential and record the accepted
 * step in the same transaction. This example keeps neither value.
 */
console.log('The simulated device confirmed its pending enrollment.')
