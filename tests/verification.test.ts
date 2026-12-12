import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
    Authenticator,
    TotpProfile,
    InvalidProfileError,
    InvalidCounterError,
    InvalidTimeError,
    CounterExhaustedError,
    TimeOverflowError,
    InvalidSecretError,
} from '../src/index.js'
import { referenceSecret } from './fixtures.js'

const maximum = 9223372036854775807n
const compatible = Authenticator.totp(TotpProfile.compatible())

for (const [index, invalid] of [
    -1,
    0.5,
    Infinity,
    NaN,
    Number.MAX_SAFE_INTEGER + 1,
    -1n,
    maximum + 1n,
].entries()) {
    test(`reject non-integral and out-of-domain position ${index + 1} at every boundary`, () => {
        const secret = referenceSecret(20)
        const hotp = Authenticator.hotp()
        assert.throws(() => hotp.generate({ secret, counter: invalid }), InvalidCounterError)
        assert.throws(
            () => hotp.verify({ secret, expectedCounter: invalid, code: '755224' }),
            InvalidCounterError,
        )
        assert.throws(() => compatible.generate({ secret, unixSeconds: invalid }), InvalidTimeError)
        assert.throws(
            () => compatible.verify({ secret, unixSeconds: 0, code: '755224', lastAcceptedStep: invalid }),
            InvalidTimeError,
        )
    })
}

for (const periodSeconds of [0, -1, 1.5, 4294967296, Infinity, NaN]) {
    test(`reject invalid TOTP period ${periodSeconds}`, () => {
        assert.throws(
            () => TotpProfile.custom({ algorithm: 'SHA256', digits: 8, periodSeconds }),
            InvalidProfileError,
        )
    })
}

test('bind an immutable copy of the issuer settings', () => {
    const settings = { ...TotpProfile.compatible() }
    const totp = Authenticator.totp(settings)
    settings.periodSeconds = 45
    assert.equal(totp.profile.periodSeconds, 30)
    assert.ok(Object.isFrozen(totp))
    assert.ok(Object.isFrozen(totp.profile))
    assert.throws(() => Authenticator.totp({ ...settings, requiresIexKey: true }), InvalidProfileError)
})

test('step zero, exclusive expiry, replay and repeated calls use distinct state', () => {
    const secret = referenceSecret(20)
    const atEnd = { secret, unixSeconds: 29, code: '755224' }
    assert.deepEqual(compatible.verify(atEnd), { matchedStep: 0n, offsetSteps: 0 })
    assert.equal(compatible.verify({ ...atEnd, lastAcceptedStep: 0 }), null)
    assert.equal(compatible.verify({ ...atEnd, unixSeconds: 30 }), null)
    assert.equal(
        compatible.verify({ ...atEnd, unixSeconds: 30, window: { pastSteps: 1 } })?.offsetSteps,
        -1,
    )
    assert.equal(compatible.verify({ ...atEnd, window: { pastSteps: 2 } })?.matchedStep, 0n)
    const next = { secret, unixSeconds: 30, code: '287082', lastAcceptedStep: 0 }
    assert.equal(compatible.verify(next)?.matchedStep, 1n)
    assert.equal(compatible.verify({ ...next, lastAcceptedStep: 1n }), null)
    assert.deepEqual(
        compatible.verify({ ...next, window: { pastSteps: 0, futureSteps: 0 } }),
        compatible.verify(next),
    )
})

for (const [offset, code] of [
    [-2, '755224'],
    [-1, '287082'],
    [0, '359152'],
    [1, '969429'],
    [2, '338314'],
] as const) {
    test(`maximum verification window finds the expected offset ${offset}`, () => {
        const input = {
            secret: referenceSecret(20),
            code,
            unixSeconds: 60,
            window: { pastSteps: 2, futureSteps: 2 },
        }
        assert.deepEqual(compatible.verify(input), { matchedStep: BigInt(2 + offset), offsetSteps: offset })
        assert.equal(compatible.verify({ ...input, lastAcceptedStep: 2 + offset }), null)
    })
}

for (const value of [-1, 2.5, 3, NaN, Infinity]) {
    test(`invalid drift ${value} cannot extend a time window`, () => {
        const input = { secret: referenceSecret(20), code: '755224', unixSeconds: 0 }
        assert.throws(
            () => compatible.verify({ ...input, window: { pastSteps: value } }),
            InvalidProfileError,
        )
        assert.throws(
            () => compatible.verify({ ...input, window: { futureSteps: value } }),
            InvalidProfileError,
        )
    })
}

test('the last complete second can be matched while its successor has no valid expiry', () => {
    const module = Authenticator.totp(
        TotpProfile.custom({ algorithm: 'SHA512', digits: 7, periodSeconds: 1 }),
    )
    const input = { secret: referenceSecret(), unixSeconds: maximum - 1n }
    const frame = module.generate(input)
    assert.equal(frame.expiresAt, maximum)
    assert.equal(
        module.verify({ ...input, code: frame.code.reveal(), window: { futureSteps: 2 } })?.matchedStep,
        maximum - 1n,
    )
    assert.throws(() => module.generate({ ...input, unixSeconds: maximum }), TimeOverflowError)
})

for (const code of ['', '75522', '755224 ', '755224\n', '７５５２２４', '75522é', '001234']) {
    test(`reject malformed or mismatched numeric token ${JSON.stringify(code)}`, () => {
        const secret = referenceSecret(20)
        assert.equal(compatible.verify({ secret, code, unixSeconds: 0 }), null)
        assert.equal(Authenticator.hotp().verify({ secret, code, expectedCounter: 0 }), null)
    })
}

test('HOTP resynchronizes from the matched counter, never the search start', () => {
    const module = Authenticator.hotp()
    const request = { secret: referenceSecret(20), code: '254676', expectedCounter: 3 }
    assert.equal(module.verify({ ...request, lookAhead: 1 }), null)
    const match = module.verify({ ...request, lookAhead: 2 })
    assert.deepEqual(match, { matchedCounter: 5n, nextCounter: 6n })
    assert.deepEqual(module.verify({ ...request, lookAhead: 10 }), match)
    assert.equal(module.verify({ ...request, expectedCounter: 6n }), null)
})

test('HOTP clips look-ahead at the last consumable position', () => {
    const module = Authenticator.hotp(8)
    const secret = referenceSecret(20)
    const counter = maximum - 1n
    const code = module.generate({ secret, counter }).reveal()
    assert.equal(
        module.verify({ secret, expectedCounter: counter, code, lookAhead: 10 })?.nextCounter,
        maximum,
    )
    assert.throws(
        () => module.enroll({ issuer: 'Test', accountName: 'demo', initialCounter: maximum }),
        CounterExhaustedError,
    )
})

for (const lookAhead of [-1, 1.25, 11, NaN, Infinity]) {
    test(`invalid lookAhead ${lookAhead} raises an error even for wrong-length input`, () => {
        assert.throws(
            () =>
                Authenticator.hotp().verify({
                    secret: referenceSecret(20),
                    code: '',
                    expectedCounter: 0,
                    lookAhead,
                }),
            InvalidProfileError,
        )
    })
}

test('one key cannot silently move between incompatible profiles', () => {
    const secret = referenceSecret(20)
    for (const module of [Authenticator.totp(), Authenticator.mixedCodes(), Authenticator.letterCodes()]) {
        assert.throws(() => module.generate({ secret, unixSeconds: 0 }), InvalidSecretError)
        assert.throws(() => module.verify({ secret, unixSeconds: 0, code: '' }), InvalidSecretError)
    }
    assert.throws(
        () =>
            Authenticator.ocra().verify({
                secret: referenceSecret(),
                question: '00000000',
                response: '237653',
            }),
        InvalidSecretError,
    )
})
