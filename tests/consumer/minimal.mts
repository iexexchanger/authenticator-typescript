import { Authenticator } from '@iexexchanger/authenticator'

/*
 * Compile this consumer with only the ECMAScript standard library. A service
 * that already has its credential bytes needs no ambient Node or browser types
 * to describe an OTP comparison, even if another build step adds them later.
 */
const sdk = new Authenticator()
const secret = sdk.secrets.fromBase32('GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ')
const match = sdk.hotp.verify({ secret, expectedCounter: 0n, code: '755224' })
if (match?.nextCounter !== 1n) {
    throw new Error('The packaged counter verifier returned an unexpected position.')
}
