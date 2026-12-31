import assert from 'node:assert/strict'
import crypto from 'node:crypto'
import { registerHooks, syncBuiltinESMExports } from 'node:module'
import { test } from 'node:test'
import { inspect } from 'node:util'
import { Authenticator, CodeGenerationError, InvalidEnrollmentError } from '../src/index.js'

const publicUri = 'otpauth://totp/Demo:alice?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ'

/**
 * A service can run ordinary enrollment and OTP verification without the
 * optional wire-format provider. Model a failed module resolution before the
 * first encrypted request so the runtime has no cached provider to reuse.
 */
test('a missing encryption provider leaves normal registration available', async () => {
    const auth = new Authenticator()
    const hook = registerHooks({
        resolve(specifier, context, nextResolve) {
            if (specifier === '@noble/ciphers/chacha.js') {
                throw new Error('synthetic provider path')
            }
            return nextResolve(specifier, context)
        },
    })
    try {
        const pending = auth.enrollment.parse(publicUri)
        await assert.rejects(auth.enrollment.encrypt(pending, 1), (error: unknown) => {
            assert.ok(error instanceof CodeGenerationError)
            assert.ok(!error.message.includes('synthetic provider path'))
            assert.equal(error.cause, undefined)
            return true
        })
        assert.equal(pending.profile.kind, 'totp')
        const verifier = auth.forProfile(pending.profile)
        const match = verifier.verify({ secret: pending.secret, code: '287082', unixSeconds: 59 })
        assert.equal(match?.matchedStep, 1n)
    } finally {
        hook.deregister()
    }
})

/**
 * PHP Sodium produced this fixture from the canonical link, including the issuer,
 * SHA1, six digits and a 30-second period. It uses the public RFC 4226 key and
 * the synthetic key and nonce pattern used by the Rust IEXSETUP1 reader tests.
 */
test('encrypted enrollment matches the authenticated PHP Sodium frame byte for byte', async (context) => {
    const auth = new Authenticator()
    const registration = auth.enrollment.parse(publicUri)
    const expectedFrame =
        'IEXSETUP1:1000:bm5ubm5ubm5ubm5ubm5ubm5ubm5ubm5umoy41LMsR_rMm2sXp0iKsW-shdpUSt0QAuShDZ13XZ3f6lSnWhsQ8fh71AoKazL2Gbl36f8nqoRch1qI17Gjzk00XS1KTKj7TZqjJSGHFGCh0-zzYVNkCTqcEgVnVFt9mny13zXKTEVBYq0jdTRQSHnlip-y11ii8lFp_CZgYg'

    context.mock.method(crypto, 'randomBytes', (size: number) =>
        Buffer.alloc(size, size === 32 ? 'k' : 'n'),
    )
    syncBuiltinESMExports()
    try {
        const frame = await auth.enrollment.encrypt(registration, 1000)
        assert.equal(frame.qr.reveal(), expectedFrame)
        assert.equal(frame.unlockKey(), 'a2tra2tra2tra2tra2tra2tra2tra2tra2tra2tra2s')
        assert.equal(frame.expiresAt, 1300n)
    } finally {
        context.mock.restoreAll()
        syncBuiltinESMExports()
    }
})

test('each envelope has independent material and only explicit disclosure exposes either part', async () => {
    const auth = new Authenticator()
    const registration = auth.scan.enroll('example')
    const first = await auth.enrollment.encrypt(registration, 1n)
    const second = await auth.enrollment.encrypt(registration, 1n)
    assert.ok(first.unlockKey() !== second.unlockKey())
    assert.ok(first.qr.reveal() !== second.qr.reveal())
    assert.ok(/^[a-zA-Z0-9_-]{43}$/.test(first.unlockKey()))
    assert.ok(!first.qr.reveal().includes(first.unlockKey()))
    assert.ok(!first.qr.reveal().includes(registration.secret.revealBase32()))
    assert.ok(Object.isFrozen(first))

    for (const description of [inspect(first), String(first), JSON.stringify(first)]) {
        assert.ok(!description.includes(first.unlockKey()))
        assert.ok(!description.includes(first.qr.reveal()))
    }
    assert.ok((await auth.qr.renderPng(first.qr)).byteLength > 0)
})

test('the exclusive deadline and issue time must both fit in the signed 64-bit domain', async () => {
    const auth = new Authenticator()
    const registration = auth.enrollment.parse(publicUri)
    const latest = 9223372036854775807n
    const frame = await auth.enrollment.encrypt(registration, latest - 300n)
    assert.equal(frame.expiresAt, latest)
    assert.ok(frame.qr.reveal().startsWith('IEXSETUP1:9223372036854775507:'))

    for (const invalid of [0, -1, 1.5, 2 ** 53, latest - 299n]) {
        await assert.rejects(auth.enrollment.encrypt(registration, invalid), InvalidEnrollmentError)
    }
    await assert.rejects(
        Reflect.apply(auth.enrollment.encrypt, auth.enrollment, [{ uri: registration.uri }, 1]),
        InvalidEnrollmentError,
    )
})

/**
 * A 1,697-byte URI plus a 24-byte nonce and 16-byte tag encodes to 2,316 bytes.
 * The 15-byte header fills a single QR symbol exactly. A longer label cannot fit.
 */
test('the frame budget includes the timestamp, authentication tag and Base64url expansion', async () => {
    const auth = new Authenticator()
    const secret = auth.secrets.fromBytes(new Uint8Array(1024).fill(120))
    const suffix = '?secret=' + secret.revealBase32()
    const exact = auth.enrollment.parse('otpauth://totp/a' + suffix)
    const over = auth.enrollment.parse('otpauth://totp/aa' + suffix)

    const frame = await auth.enrollment.encrypt(exact, 1000)
    assert.equal(frame.qr.reveal().length, 2331)
    await assert.rejects(auth.enrollment.encrypt(over, 1000), InvalidEnrollmentError)
})

test('a failed entropy source returns a sanitized error and leaves the next issuance independent', async (context) => {
    const auth = new Authenticator()
    const registration = auth.enrollment.parse(publicUri)
    const temporaryKey = Buffer.alloc(32, 'k')
    context.mock.method(crypto, 'randomBytes', (size: number) => {
        if (size === temporaryKey.length) {
            return temporaryKey
        }
        throw new Error('synthetic provider detail')
    })
    syncBuiltinESMExports()
    try {
        await assert.rejects(auth.enrollment.encrypt(registration, 1), (error: unknown) => {
            assert.ok(error instanceof CodeGenerationError)
            assert.ok(!error.message.includes('synthetic provider detail'))
            assert.equal(error.cause, undefined)
            return true
        })
    } finally {
        context.mock.restoreAll()
        syncBuiltinESMExports()
    }
    assert.ok(temporaryKey.every((byte) => byte === 0))
    assert.equal((await auth.enrollment.encrypt(registration, 2)).expiresAt, 302n)
})
