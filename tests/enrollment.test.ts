import { test } from 'node:test'
import assert from 'node:assert/strict'
import {
    Authenticator,
    TotpProfile,
    InvalidEnrollmentError,
    InvalidCounterError,
    type CredentialProfile,
    type Enrollment,
    type SharedSecret,
} from '../src/index.js'

const key = 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ'
const key32 = 'A'.repeat(52)
const parser = Authenticator.enrollmentUris()
const account = { issuer: 'Example', accountName: 'demo' }
const base = 'otpauth://totp/Example:demo?secret=' + key
const hotp = 'otpauth://hotp/demo?secret=' + key
const custom = TotpProfile.custom({ algorithm: 'SHA512', digits: 7, periodSeconds: 45 })

/** Check both module-specific import and the protocol-neutral reader against fresh enrollment bytes. */
function checkRegistration(
    module: {
        readonly profile: CredentialProfile
        import(uri: string): Enrollment
        generateSecret(): SharedSecret
    },
    registration: Enrollment,
    keySize: number,
) {
    const link = registration.uri.reveal()
    const imported = module.import(link)
    assert.ok(imported.uri.reveal() === link, 'Profile-specific import changed the registration URI.')
    assert.equal(imported.secret.byteLength, keySize)
    const original = registration.secret.revealBytes()
    const restored = imported.secret.revealBytes()
    assert.ok(Buffer.from(restored).equals(original), 'Import changed the registration key.')
    assert.deepEqual(imported.profile, module.profile)
    assert.equal(imported.issuer, registration.issuer)
    assert.equal(imported.accountName, registration.accountName)
    assert.equal(imported.serviceId, registration.serviceId)
    assert.equal(imported.initialCounter, registration.initialCounter)
    assert.ok(Object.isFrozen(imported))
    assert.ok(Object.isFrozen(imported.profile))
    assert.equal(module.generateSecret().byteLength, keySize)
    assert.ok(parser.parse(link).uri.reveal() === link, 'Generic import changed the registration URI.')
}

for (const [module, size] of [
    [Authenticator.totp(), 32],
    [Authenticator.totp(TotpProfile.compatible()), 20],
    [Authenticator.totp(custom), 64],
    [Authenticator.hotp(), 20],
    [Authenticator.mixedCodes(), 32],
    [Authenticator.letterCodes(), 32],
    [Authenticator.ocra(), 20],
] as const) {
    test(`issue and re-import ${module.profile.kind} with ${size} bytes`, () => {
        const registration = module.enroll(account)
        checkRegistration(module, registration, size)
        assert.equal(registration.initialCounter, module.profile.kind === 'hotp' ? 0n : null)
        assert.equal(registration.serviceId, null)
    })
}

test('Scan credentials use an exact service identity instead of labels', () => {
    const module = Authenticator.scan()
    const registration = module.enroll('demo@example.test')
    checkRegistration(module, registration, 32)
    assert.equal(registration.issuer, null)
    assert.equal(registration.accountName, null)
    assert.equal(registration.serviceId, 'demo@example.test')
    assert.throws(() => module.enroll(' demo '), InvalidEnrollmentError)
})

for (const size of [6, 7, 8] as const) {
    test(`preserve all ${size}-symbol profiles in canonical links`, () => {
        for (const module of [
            Authenticator.hotp(size),
            Authenticator.mixedCodes(size),
            Authenticator.letterCodes(size),
            Authenticator.totp(TotpProfile.custom({ ...custom, digits: size })),
        ]) {
            const registration = module.enroll(account)
            assert.ok(registration.uri.reveal().includes('digits=' + size))
            assert.deepEqual(module.import(registration.uri.reveal()).profile, module.profile)
        }
    })
}

test('exact decimal counter survives URI import, including positions above 2^53', () => {
    const module = Authenticator.hotp()
    const initialCounter = 9223372036854775806n
    const issued = module.enroll({ ...account, initialCounter })
    checkRegistration(module, issued, 20)
    const parsed = module.import(hotp + '&counter=000' + initialCounter)
    assert.equal(parsed.initialCounter, initialCounter)
    assert.ok(parsed.uri.reveal().endsWith('counter=9223372036854775806'))
    assert.throws(() => module.enroll({ ...account, initialCounter: -1 }), InvalidCounterError)
})

test('a public TOTP link never grants the iEX key policy implicitly', () => {
    const link = base + '&digits=8&algorithm=sha256&period=030'
    const imported = parser.parse(link)
    assert.ok(imported.profile.kind === 'totp')
    assert.equal(imported.profile.requiresIexKey, false)
    assert.equal(imported.secret.byteLength, 20)
    assert.throws(() => Authenticator.totp().import(link), InvalidEnrollmentError)
    assert.throws(() => Authenticator.totp().import(base), InvalidEnrollmentError)
    const trusted = Authenticator.totp().import(link.replace(key, key32))
    assert.ok(trusted.profile.requiresIexKey)
})

test('canonical URIs escape reserved characters and decode each value once', () => {
    const issuer = "O'Reilly!*()"
    const registration = Authenticator.totp().enroll({ issuer, accountName: '  a/%2F?x+y @é\u00a0' })
    const escaped = 'O%27Reilly%21%2A%28%29'
    const expected =
        'otpauth://totp/' +
        escaped +
        ':a%2F%252F%3Fx%2By%20%40%C3%A9?secret=' +
        registration.secret.revealBase32() +
        '&issuer=' +
        escaped +
        '&algorithm=SHA256&digits=8&period=30'
    assert.ok(registration.uri.reveal() === expected, 'The canonical URI did not preserve label escaping.')
    assert.equal(parser.parse(registration.uri.reveal()).accountName, 'a/%2F?x+y @é')
    assert.equal(parser.parse('otpauth://totp/demo?secret=' + key + '&issuer=Shop').issuer, 'Shop')
    assert.equal(parser.parse('otpauth://totp/Shop%3Ademo?secret=' + key).issuer, 'Shop')
})

test('only standard numeric fields allow escaped digits', () => {
    const registration = parser.parse(base + '&digits=%36&period=%33%30')
    assert.deepEqual(registration.profile, TotpProfile.compatible())
    const link = 'iexauth://mixed-v1/demo?secret=' + key32 + '&digits='
    assert.equal(parser.parse(link + '6').profile.kind, 'mixed-v1')
    assert.throws(() => parser.parse(link + '%36'), InvalidEnrollmentError)
})

const invalidSuffixes = [
    '&secret=A',
    '&issuer=other',
    '&digits=',
    '&period=0',
    '&period=30.0',
    '&counter=1',
    '#',
    '&x=y',
    '&digits=6&digits=7',
    '&algorithm=md5',
    '&algorithm=ſha1',
    '&period=4294967296',
    '&digits=9',
    '&issuer=%GG',
    '&digits',
    '&per%69od=30',
    '&digits=6&period=30&issuer=Example&algorithm=sha1&extra=1',
    '&period=1e3',
    '&digits=6\n',
]
const labels = [
    '',
    'user/name',
    'a::b',
    'a%00',
    '%20',
    '%FF',
    'a%E2%80%AE',
    'x%EF%B8%8F',
    'a%',
    'x'.repeat(193),
    '\u0344'.repeat(96),
    '\ud800',
    '%E2%80%8B',
    '%0A',
    'prefix:bad:label',
    '\u202a',
    'q\u{e0001}',
    '\u00ad',
    'x\u3164',
    'é'.repeat(97),
]
const invalidLinks = [
    ...invalidSuffixes.map((suffix) => base + suffix),
    ...labels.map((label) => 'otpauth://totp/' + label + '?secret=' + key),
    hotp,
    hotp + '&counter=9223372036854775808',
    hotp + '&counter=10000000000000000000',
    hotp + '&counter=9223372036854775807',
    hotp + '&counter=0&algorithm=sha256',
    hotp + '&counter=-1',
    'otpauth://totp/demo?secret=AAAA',
    'iexauth://unknown/test?secret=' + key,
    'iexauth://mixed-v1/demo?secret=' + key,
    'iexauth://ocra-qn08/demo?secret=' + key + '&digits=6',
    'iexauth://scan-v1/demo?issuer=Example&secret=' + key32,
    'otpauth://totp/demo?digits=8',
    'iexauth://mixed-v1/demo?secret=' + key32 + '&digits=07',
    'iexauth://scan-v1/issuer:demo?secret=' + key32,
    'x'.repeat(8193),
    'é'.repeat(4097),
    base + '&issuer=%FF',
    'otpauth://totp/demo?secret=' + key + '&issuer=',
]
for (const [index, link] of invalidLinks.entries()) {
    test(`reject malformed registration ${index + 1} with a value-free SDK error`, () => {
        assert.throws(
            () => parser.parse(link),
            (error: unknown) => {
                assert.ok(error instanceof InvalidEnrollmentError)
                assert.ok(!error.message.includes(key))
                assert.equal(error.cause, undefined)
                return true
            },
        )
    })
}

test('module-specific import refuses other kinds and different widths', () => {
    assert.throws(() => Authenticator.hotp(7).import(hotp + '&counter=0'), InvalidEnrollmentError)
    assert.throws(() => Authenticator.ocra().import(base), InvalidEnrollmentError)
    const link = 'iexauth://mixed-v1/example?secret=' + key32
    assert.throws(() => Authenticator.letterCodes().import(link), InvalidEnrollmentError)
    assert.throws(() => Authenticator.mixedCodes(7).import(link), InvalidEnrollmentError)
})

/** Build legal links of exact raw byte lengths. Surrounding spaces disappear only after preflight. */
function sizedLink(index: number, length: number): string {
    const link = 'otpauth://totp/Example:account-' + index + '?secret=' + key + '&issuer=Example'
    return link.padEnd(length, ' ')
}

test('batch checks exact byte and item boundaries before processing', () => {
    assert.equal(parser.parse(sizedLink(0, 8192)).issuer, 'Example')
    assert.throws(() => parser.parse(sizedLink(0, 8193)), InvalidEnrollmentError)
    const links = Array.from({ length: 64 }, (_, i) => sizedLink(i, 4096))
    const entries = parser.parseBatch(links)
    assert.equal(entries.length, 64)
    assert.equal(entries[63]?.accountName, 'account-63')
    assert.ok(Object.isFrozen(entries))
    assert.throws(() => parser.parseBatch([]), InvalidEnrollmentError)
    assert.throws(() => parser.parseBatch([...links, base]), InvalidEnrollmentError)
    links[63] = sizedLink(63, 4097)
    assert.throws(() => parser.parseBatch(links), InvalidEnrollmentError)
    assert.equal(parser.parseBatch([base]).length, 1)
})

test('identical display names cannot be imported twice under different protocols', () => {
    const ocra = 'iexauth://ocra-qn08/Example:demo?secret=' + key
    assert.throws(() => parser.parseBatch([base, ocra]), InvalidEnrollmentError)
    assert.equal(parser.parseBatch([base, ocra.replace('Example', 'Other')]).length, 2)
})
