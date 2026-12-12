import { test } from 'node:test'
import assert from 'node:assert/strict'
import {
    Authenticator,
    InvalidEnrollmentError,
    InvalidProfileError,
    InvalidSecretError,
    QrRenderingError,
    TotpProfile,
    type CounterBasedCodeVerifier,
    type TimeBasedCodeVerifier,
} from '../src/index.js'
import { referenceSecret } from './fixtures.js'

test('typed service contracts can be injected without exposing registration operations', () => {
    const timed: TimeBasedCodeVerifier = Authenticator.totp()
    const counter: CounterBasedCodeVerifier = Authenticator.hotp()
    assert.equal(
        timed.verify({ secret: referenceSecret(), code: '46119246', unixSeconds: 59 })?.matchedStep,
        1n,
    )
    assert.equal(
        counter.verify({ secret: referenceSecret(20), code: '755224', expectedCounter: 0 })?.nextCounter,
        1n,
    )
})

test('an explicit expected profile on the generic reader carries its own key policy', () => {
    const read = Authenticator.enrollmentUris()
    const issued = Authenticator.totp().enroll({ issuer: 'Example', accountName: 'demo' })
    const profile = { ...TotpProfile.iex() }
    const parsed = read.parse(issued.uri.reveal(), profile)
    profile.requiresIexKey = false
    assert.deepEqual(parsed.profile, TotpProfile.iex())
    assert.ok(Object.isFrozen(parsed.profile))
    assert.equal(parsed.uri.kind, 'enrollment')
    assert.throws(() => read.parse(issued.uri.reveal(), TotpProfile.compatible()), InvalidEnrollmentError)
    const link = 'otpauth://totp/demo?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&algorithm=SHA256&digits=8'
    assert.throws(() => read.parse(link, TotpProfile.iex()), InvalidEnrollmentError)
})

test('all service-specific settings can be checked during generic imports', () => {
    const account = { issuer: 'Service', accountName: 'demo' }
    const entries = [
        Authenticator.hotp(7).enroll(account),
        Authenticator.mixedCodes(6).enroll(account),
        Authenticator.letterCodes().enroll(account),
        Authenticator.ocra().enroll(account),
        Authenticator.scan().enroll('demo'),
    ]
    for (const entry of entries) {
        const parsed = Authenticator.enrollmentUris().parse(entry.uri.reveal(), entry.profile)
        assert.deepEqual(parsed.profile, entry.profile)
        assert.ok(Object.isFrozen(parsed.profile))
    }
})

/** Reflect.apply represents untyped JavaScript callers without casting data to SDK interfaces. */
test('invalid runtime settings fail even when the caller does not use TypeScript', () => {
    const module = Authenticator.totp()
    const execution = { secret: referenceSecret(), unixSeconds: 59, code: '46119246' }
    for (const candidate of [null, {}, 'SHA1', { ...TotpProfile.iex(), requiresIexKey: 'yes' }]) {
        assert.throws(
            () => Reflect.apply(Authenticator.totp, Authenticator, [candidate]),
            InvalidProfileError,
        )
    }
    for (const window of [true, 1, [], null, '2']) {
        assert.throws(
            () => Reflect.apply(module.verify, module, [{ ...execution, window }]),
            InvalidProfileError,
        )
    }
    for (const digits of [0, 5, 9, 6.5, '6', null]) {
        assert.throws(() => Reflect.apply(Authenticator.hotp, Authenticator, [digits]), InvalidProfileError)
    }
    assert.throws(
        () => Reflect.apply(module.generate, module, [{ ...execution, secret: {} }]),
        InvalidSecretError,
    )
    for (const value of [[], {}, [null], new Array(3), [1]]) {
        const parser = Authenticator.enrollmentUris()
        assert.throws(() => Reflect.apply(parser.parseBatch, parser, [value]), InvalidEnrollmentError)
    }
    for (const service of [module, Authenticator.hotp()]) {
        assert.throws(
            () => Reflect.apply(service.enroll, service, [{ accountName: 'demo' }]),
            InvalidEnrollmentError,
        )
    }
})

test('ordinary strings cannot be passed to the PNG renderer at runtime', async () => {
    const renderer = Authenticator.qr()
    await assert.rejects(
        async () => Reflect.apply(renderer.renderPng, renderer, ['unsupported']),
        QrRenderingError,
    )
})
