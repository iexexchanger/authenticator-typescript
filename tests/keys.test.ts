import assert from 'node:assert/strict'
import { inspect } from 'node:util'
import { test } from 'node:test'
import { Authenticator, InvalidSecretError, InvalidRecoveryCodeCountError } from '../src/index.js'
import { referenceSecret } from './fixtures.js'

const auth = new Authenticator()

const factory = auth.secrets
for (const size of [16, 17, 18, 19, 20, 21, 31, 32, 33, 63, 64, 127, 128, 255, 256, 512, 1023, 1024]) {
    test(`Base32 round trip at ${size} bytes with canonical padding, lowercase and no padding`, () => {
        const original = Uint8Array.from({ length: size }, (_, index) => (17 * index + size) % 256)
        const secret = factory.fromBytes(original)
        const text = secret.revealBase32()
        assert.equal(text.length, Math.ceil((size * 8) / 5))
        const padded = text.padEnd(Math.ceil(size / 5) * 8, '=')
        for (const encoding of [text, text.toLowerCase(), padded, padded.toLowerCase()]) {
            assert.deepEqual(factory.fromBase32(encoding).revealBytes(), original)
        }
    })
}

for (const length of [0, 1, 15, 1025, 4096]) {
    test(`reject ${length} raw bytes outside key limits`, () => {
        assert.throws(() => factory.fromBytes(new Uint8Array(length)), InvalidSecretError)
    })
}

const zeros = 'A'.repeat(26)
const malformed = [
    '',
    '!'.repeat(26),
    zeros + ' ',
    '0' + zeros,
    '8' + zeros,
    'A'.repeat(25) + 'B',
    zeros + '=',
    zeros + '=======',
    'A'.repeat(27),
    'A'.repeat(25),
    'A'.repeat(1640),
    'A'.repeat(1641),
    'A'.repeat(24),
    zeros + '=\n',
    zeros + 'é',
    zeros + 'K',
    'Ａ'.repeat(26),
    'A=A' + zeros,
]
for (const [index, text] of malformed.entries()) {
    test(`reject invalid Base32 spelling or decoded size ${index + 1}`, () => {
        assert.throws(() => factory.fromBase32(text), InvalidSecretError)
    })
}

test('manual setup uses known unpadded RFC key text', () => {
    assert.equal(referenceSecret().revealBase32(), 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZA')
})

test('diagnostics are redacted even for nested credentials and timed results', () => {
    const registration = auth.totp.enroll({ issuer: 'Example', accountName: 'demo' })
    const timed = auth.totp.generate({ secret: registration.secret, unixSeconds: 0 })
    const backup = auth.recovery.generate(1)
    const challenge = auth.scan.forSecurityChange({
        serviceId: 'demo',
        unixSeconds: 10,
        expiresAt: 11,
        action: 'ENABLE',
        feature: 'MFA',
    })
    for (const item of [
        registration,
        registration.uri,
        registration.secret,
        timed,
        timed.code,
        challenge,
        ...backup,
    ]) {
        assert.ok(inspect(item) === '[redacted]', 'Node inspection must redact the whole value.')
        assert.ok(JSON.stringify({ item }) === '{"item":"[redacted]"}', 'JSON must redact nested values.')
        assert.ok(String(item) === '[redacted]', 'Implicit conversion must redact the whole value.')
        assert.ok(Object.isFrozen(item))
    }
})

for (const count of [1, 10, 100]) {
    test(`issue ${count} independent 128-bit recovery codes`, () => {
        const batch = auth.recovery.generate(count)
        assert.ok(Object.isFrozen(batch))
        assert.equal(batch.length, count)
        const values = new Set(batch.map((item) => item.reveal()))
        assert.equal(values.size, count)
        for (const text of values) {
            assert.ok(/^[A-Z2-7]{26}$/.test(text), 'A recovery value has an invalid encoding.')
            assert.equal(factory.fromBase32(text).byteLength, 16)
        }
    })
}
test('the default recovery batch contains ten values', () => {
    assert.equal(auth.recovery.generate().length, 10)
})
for (const count of [-1, 0, 0.1, 101, Infinity, NaN]) {
    test(`reject invalid recovery count ${count}`, () => {
        assert.throws(() => auth.recovery.generate(count), InvalidRecoveryCodeCountError)
    })
}

test('key policy uses the length of the owned byte view even if an input shadows its length', () => {
    const bytes = new Uint8Array(15)
    Object.defineProperty(bytes, 'byteLength', { value: 20 })
    assert.throws(() => factory.fromBytes(bytes), InvalidSecretError)
})
