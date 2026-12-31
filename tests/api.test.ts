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

const auth = new Authenticator()

test('typed service contracts can be injected without exposing registration operations', () => {
    const timed: TimeBasedCodeVerifier = auth.totp
    const counter: CounterBasedCodeVerifier = auth.hotp
    assert.equal(
        timed.verify({ secret: referenceSecret(), code: '46119246', unixSeconds: 59 })?.matchedStep,
        1n,
    )
    assert.equal(
        counter.verify({ secret: referenceSecret(20), code: '755224', expectedCounter: 0 })?.nextCounter,
        1n,
    )
})

test('a known issuer profile enforces its original key policy on import', () => {
    const issued = auth.totp.enroll({ issuer: 'Example', accountName: 'demo' })
    const profile = { ...TotpProfile.iex() }
    const parsed = auth.forProfile(profile).import(issued.uri.reveal())
    profile.requiresIexKey = false
    assert.deepEqual(parsed.profile, TotpProfile.iex())
    assert.ok(Object.isFrozen(parsed.profile))
    assert.equal(parsed.uri.kind, 'enrollment')
    assert.throws(
        () => auth.forProfile(TotpProfile.compatible()).import(issued.uri.reveal()),
        InvalidEnrollmentError,
    )
    const link = 'otpauth://totp/demo?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&algorithm=SHA256&digits=8'
    assert.throws(() => auth.totp.import(link), InvalidEnrollmentError)
})

test('trusted settings select the correct parser for each credential family', () => {
    const account = { issuer: 'Service', accountName: 'demo' }
    const entries = [
        auth.forProfile({ kind: 'hotp', digits: 7 }).enroll(account),
        auth.forProfile({ kind: 'mixed-v1', length: 6 }).enroll(account),
        auth.letters.enroll(account),
        auth.ocra.enroll(account),
        auth.scan.enroll('demo'),
    ]
    for (const entry of entries) {
        const parsed = auth.forProfile(entry.profile).import(entry.uri.reveal())
        assert.deepEqual(parsed.profile, entry.profile)
        assert.ok(Object.isFrozen(parsed.profile))
    }
})

/**
 * Untyped integrations can supply any JavaScript value at runtime. Reflection keeps the
 * checked TypeScript declarations intact while exercising the public runtime guards.
 */
test('invalid runtime settings fail even when the caller does not use TypeScript', () => {
    const module = auth.totp
    const execution = { secret: referenceSecret(), unixSeconds: 59, code: '46119246' }
    for (const candidate of [null, {}, 'SHA1', { ...TotpProfile.iex(), requiresIexKey: 'yes' }]) {
        assert.throws(() => Reflect.construct(Authenticator, [{ totp: candidate }]), InvalidProfileError)
    }
    for (const window of [true, 1, [], null, '2']) {
        assert.throws(
            () => Reflect.apply(module.verify, module, [{ ...execution, window }]),
            InvalidProfileError,
        )
    }
    for (const digits of [0, 5, 9, 6.5, '6', null]) {
        assert.throws(() => Reflect.construct(Authenticator, [{ hotpDigits: digits }]), InvalidProfileError)
    }
    assert.throws(
        () => Reflect.apply(module.generate, module, [{ ...execution, secret: {} }]),
        InvalidSecretError,
    )
    for (const value of [[], {}, [null], new Array(3), [1]]) {
        const parser = auth.enrollment
        assert.throws(() => Reflect.apply(parser.parseBatch, parser, [value]), InvalidEnrollmentError)
    }
    for (const service of [module, auth.hotp]) {
        assert.throws(
            () => Reflect.apply(service.enroll, service, [{ accountName: 'demo' }]),
            InvalidEnrollmentError,
        )
    }
})

test('ordinary strings cannot be passed to the PNG renderer at runtime', async () => {
    const renderer = auth.qr
    await assert.rejects(
        async () => Reflect.apply(renderer.renderPng, renderer, ['unsupported']),
        QrRenderingError,
    )
})
