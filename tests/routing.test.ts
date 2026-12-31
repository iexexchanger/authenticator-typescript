import assert from 'node:assert/strict'
import { test } from 'node:test'
import { Authenticator, InvalidProfileError, TotpProfile } from '../src/index.js'

test('one worker can select trusted per-device profiles without changing its defaults', () => {
    const auth = new Authenticator({ hotpDigits: 8, mixedLength: 6, letterLength: 7 })
    const secret = auth.secrets.fromBytes(Buffer.from('12345678901234567890'))
    const compatible = auth.forProfile(TotpProfile.compatible())
    const counter = auth.forProfile({ kind: 'hotp', digits: 6 })
    const code = '755224'

    assert.equal(compatible.verify({ secret, code, unixSeconds: 0 })?.matchedStep, 0n)
    assert.equal(counter.verify({ secret, code, expectedCounter: 0 })?.nextCounter, 1n)
    assert.equal(auth.forProfile({ kind: 'letters-v1', length: 6 }).profile.length, 6)
    assert.equal(auth.forProfile({ kind: 'mixed-v1', length: 7 }).profile.length, 7)
    assert.equal(auth.forProfile({ kind: 'scan-v1' }).profile.kind, 'scan-v1')
    assert.equal(auth.forProfile({ kind: 'ocra-qn08' }).profile.kind, 'ocra-qn08')

    assert.equal(auth.hotp.profile.digits, 8)
    assert.equal(auth.mixed.profile.length, 6)
    assert.equal(auth.letters.profile.length, 7)
    assert.deepEqual(auth.totp.profile, TotpProfile.iex())
    assert.ok(Object.isFrozen(auth))
})

test('configuration is a snapshot and unknown issuer settings fail during selection', () => {
    const profile = { ...TotpProfile.compatible() }
    const auth = new Authenticator({ totp: profile })
    profile.periodSeconds = 90
    assert.equal(auth.totp.profile.periodSeconds, 30)

    for (const options of [null, 7, [], { hotpDigit: 7 }, { mixedLength: null }, { totp: null }]) {
        assert.throws(() => Reflect.construct(Authenticator, [options]), InvalidProfileError)
    }
    for (const invalid of [null, 5, { kind: 'unknown' }, { kind: 'hotp', digits: 5 }]) {
        assert.throws(() => Reflect.apply(auth.forProfile, auth, [invalid]), InvalidProfileError)
    }
})
