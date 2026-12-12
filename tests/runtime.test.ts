import assert from 'node:assert/strict'
import { test } from 'node:test'
import { isUint8Array } from 'node:util/types'
import { runInNewContext } from 'node:vm'
import {
    Authenticator,
    InvalidInputError,
    InvalidEnrollmentError,
    InvalidSecretError,
    QrRenderingError,
} from '../src/index.js'
import { referenceSecret } from './fixtures.js'

test('import a Uint8Array slice from a separate Node context without retaining its backing store', () => {
    const source: unknown = runInNewContext('Uint8Array.from(bytes).subarray(1, 21)', {
        bytes: Buffer.from('_12345678901234567890_'),
    })
    assert.ok(isUint8Array(source))
    const secret = Authenticator.secrets().fromBytes(source)
    source.fill(0)
    const exported = secret.revealBytes()
    assert.equal(exported.buffer.byteLength, 20)
    exported.fill(0)

    const match = Authenticator.hotp().verify({
        secret,
        code: '254676',
        expectedCounter: 3n,
        lookAhead: 10,
    })
    assert.deepEqual(match, { matchedCounter: 5n, nextCounter: 6n })
})

test('other typed arrays and data views are never reinterpreted as key bytes', () => {
    const keys = Authenticator.secrets()
    const buffer = new ArrayBuffer(32)
    for (const value of [
        buffer,
        new Uint16Array(buffer),
        new Uint8ClampedArray(buffer),
        new DataView(buffer),
    ]) {
        assert.throws(() => Reflect.apply(keys.fromBytes, keys, [value]), InvalidSecretError)
    }
})

test('reusing a module across keys and complete search windows does not retain caller state', () => {
    const timed = Authenticator.totp()
    const input = {
        secret: referenceSecret(),
        unixSeconds: 99n,
        code: '46119246',
        window: { pastSteps: 2, futureSteps: 2 },
    }
    const second = Authenticator.secrets().fromBytes(new Uint8Array(32).fill(7))
    const otherCode = timed.generate({ secret: second, unixSeconds: 99n }).code.reveal()
    for (let attempt = 0; attempt < 3; attempt++) {
        assert.deepEqual(timed.verify(input), { matchedStep: 1n, offsetSteps: -2 })
        assert.equal(timed.verify({ ...input, lastAcceptedStep: 1n }), null)
        assert.equal(timed.verify({ ...input, secret: second, code: otherCode })?.matchedStep, 3n)
        input.secret.revealBytes().fill(0)
    }
})

const timed = Authenticator.totp()
const counter = Authenticator.hotp()
const ocra = Authenticator.ocra()
const scan = Authenticator.scan()

// Reflect.apply models JavaScript callers without weakening the SDK's TypeScript signatures.
const operations = {
    timedGeneration: (value: unknown) => Reflect.apply(timed.generate, timed, [value]),
    timedVerification: (value: unknown) => Reflect.apply(timed.verify, timed, [value]),
    counterGeneration: (value: unknown) => Reflect.apply(counter.generate, counter, [value]),
    counterVerification: (value: unknown) => Reflect.apply(counter.verify, counter, [value]),
    ocraVerification: (value: unknown) => Reflect.apply(ocra.verify, ocra, [value]),
    scanVerification: (value: unknown) => Reflect.apply(scan.verify, scan, [value]),
    payment: (value: unknown) => Reflect.apply(scan.forPayment, scan, [value]),
    withdrawal: (value: unknown) => Reflect.apply(scan.forWithdrawal, scan, [value]),
    payout: (value: unknown) => Reflect.apply(scan.forPayoutDestinationChange, scan, [value]),
    securityChange: (value: unknown) => Reflect.apply(scan.forSecurityChange, scan, [value]),
    roleChange: (value: unknown) => Reflect.apply(scan.forRoleChange, scan, [value]),
}

for (const [name, invoke] of Object.entries(operations)) {
    test(name + ' reports malformed JavaScript requests through the SDK error hierarchy', () => {
        for (const invalid of [null, undefined, false, 1, 'invalid', []]) {
            assert.throws(() => invoke(invalid), InvalidInputError)
        }
    })
}

test('reject a missing or non-callable custom QR renderer at selection time', () => {
    for (const invalid of [null, {}, { renderPng: 1 }]) {
        assert.throws(() => Reflect.apply(Authenticator.qr, Authenticator, [invalid]), QrRenderingError)
    }
})

test('trim only permitted outer spaces and preserve internal separators during batch import', () => {
    const suffix = '?secret=' + referenceSecret(20).revealBase32()
    const link = 'otpauth://totp/\u00a0Shop\u3000:\u202fA\u2003\u2003B\u2007' + suffix
    const parser = Authenticator.enrollmentUris()
    const [entry] = parser.parseBatch([link])
    assert.equal(entry?.issuer, 'Shop')
    assert.equal(entry?.accountName, 'A\u2003\u2003B')
    for (const character of ['\n', '\r', '\t', '\u2028', '\u2029', '\ufeff']) {
        const invalid = 'otpauth://totp/' + encodeURIComponent(character) + 'demo' + suffix
        assert.throws(() => parser.parseBatch([link, invalid]), InvalidEnrollmentError)
    }
})
