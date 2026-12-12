import assert from 'node:assert/strict'
import { test } from 'node:test'
import { inspect } from 'node:util'
import {
    Authenticator,
    TotpProfile,
    InvalidSecretError,
    InvalidEnrollmentError,
    InvalidCounterError,
    InvalidTimeError,
} from '../src/index.js'
import { referenceSecret } from './fixtures.js'

test('iEX is the explicit default while imported compatible keys retain their profile', () => {
    const totp = Authenticator.totp()
    const secret = referenceSecret()
    const input = { secret, unixSeconds: 59, code: '46119246' }
    assert.deepEqual(totp.profile, TotpProfile.iex())
    assert.deepEqual(totp.verify(input), { matchedStep: 1n, offsetSteps: 0 })
    const compatible = Authenticator.totp(TotpProfile.compatible())
    assert.equal(
        compatible.generate({ secret: referenceSecret(20), unixSeconds: 59 }).code.reveal(),
        '287082',
    )
    assert.deepEqual(totp.verify(input), { matchedStep: 1n, offsetSteps: 0 })
    assert.throws(() => totp.verify({ ...input, secret: referenceSecret(20) }), InvalidSecretError)
})

test('timed and counter collisions have distinct deterministic policies', () => {
    const secret = referenceSecret(20)
    const timed = Authenticator.totp(TotpProfile.compatible())
    const input = { secret, code: '911617', unixSeconds: 910737 * 30, window: { futureSteps: 1 } }
    assert.deepEqual(timed.verify(input), { matchedStep: 910738n, offsetSteps: 1 })
    assert.equal(timed.verify({ ...input, lastAcceptedStep: 910737n }), null)
    assert.equal(
        Authenticator.hotp().verify({ secret, code: '911617', expectedCounter: 910737, lookAhead: 1 }),
        null,
    )
})

test('unsafe numbers fail instead of rounding before HMAC input', () => {
    const secret = referenceSecret(20)
    assert.throws(() => Authenticator.hotp().generate({ secret, counter: 2 ** 53 }), InvalidCounterError)
    assert.throws(
        () => Authenticator.totp().generate({ secret: referenceSecret(), unixSeconds: 2 ** 53 }),
        InvalidTimeError,
    )
})

test('secret import and explicit disclosure never share mutable key buffers', () => {
    const bytes = Buffer.from('12345678901234567890')
    const secret = Authenticator.secrets().fromBytes(bytes)
    bytes.fill(0)
    secret.revealBytes().fill(0)
    assert.equal(secret.revealBase32(), 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ')
    assert.doesNotMatch(inspect(secret), /12345|GEZD/)
    assert.doesNotMatch(JSON.stringify(secret), /12345|GEZD/)
})

test('NFC-normalized issuer and literal plus survive a strict canonical round trip', () => {
    const link =
        'otpauth://totp/Cafe%CC%81:demo+one?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=Caf%C3%A9'
    const module = Authenticator.totp(TotpProfile.compatible())
    const registration = module.import(link)
    assert.equal(registration.accountName, 'demo+one')
    assert.equal(registration.issuer, 'Café')
    assert.match(registration.uri.reveal(), /^otpauth:\/\/totp\/Caf%C3%A9:demo%2Bone\?/)
    assert.throws(
        () => Authenticator.enrollmentUris().parseBatch([link, registration.uri.reveal()]),
        InvalidEnrollmentError,
    )
    assert.throws(() => Authenticator.totp().import(link), InvalidEnrollmentError)
})

test('Scan issuance preserves decimal bytes and binds each action to an expiring context', () => {
    const scan = Authenticator.scan()
    const challenge = scan.forPayment({
        serviceId: 'demo',
        unixSeconds: 40,
        expiresAt: 160,
        amount: '45.1200',
        asset: 'USD',
        recipient: 'A-24',
    })
    const expected = /^IEX-SIGN-1\|demo\|PAY\|45\.1200\|USD\|A-24\|[a-f0-9]{32}\|160$/
    assert.ok(expected.test(challenge.revealPayload()), 'Unexpected Scan payment encoding.')
    assert.ok(!JSON.stringify(challenge).includes('45.1200'), 'Serialized payment must be redacted.')
})
