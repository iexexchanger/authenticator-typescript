import { Authenticator } from '../src/index.js'

const auth = new Authenticator()

/*
 * Confirm the account owner before requesting a replacement batch.
 * Another call creates different codes, so a page refresh must obey
 * the same replacement policy as any other issuance.
 */
const batchSize = 10
const codes = auth.recovery.generate(batchSize)

if (codes.length !== batchSize) {
    throw new Error('Incomplete recovery batch.')
}

/*
 * Reveal values only for protected delivery to the owner. The application
 * saves verification material, retires the old batch and consumes each
 * code at most once. The example exposes only the batch size.
 */
console.log('Prepared %d recovery codes for secure delivery.', codes.length)
