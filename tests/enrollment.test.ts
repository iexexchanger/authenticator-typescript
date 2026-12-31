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

const auth = new Authenticator()

const key = 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ'
const key32 = 'A'.repeat(52)
const parser = auth.enrollment
const account = { issuer: 'Example', accountName: 'demo' }
const base = 'otpauth://totp/Example:demo?secret=' + key
const hotp = 'otpauth://hotp/demo?secret=' + key
const custom = TotpProfile.custom({ algorithm: 'SHA512', digits: 7, periodSeconds: 45 })

/**
 * Check the two supported import paths against one locally issued registration.
 *
 * @param module Resource that issued the credential and enforces its key policy.
 * @param registration Original link, key, profile and normalized display identity.
 * @param keySize Number of bytes required for a newly issued key of this type.
 */
function checkRegistration(
    module: {
        readonly profile: CredentialProfile
        import(uri: string): Enrollment
        generateSecret(): SharedSecret
    },
    registration: Enrollment,
    keySize: number,
): void {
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
    [auth.totp, 32],
    [new Authenticator({ totp: TotpProfile.compatible() }).totp, 20],
    [new Authenticator({ totp: custom }).totp, 64],
    [auth.hotp, 20],
    [auth.mixed, 32],
    [auth.letters, 32],
    [auth.ocra, 20],
] as const) {
    test(`issue and re-import ${module.profile.kind} with ${size} bytes`, () => {
        const registration = module.enroll(account)
        checkRegistration(module, registration, size)
        assert.equal(registration.initialCounter, module.profile.kind === 'hotp' ? 0n : null)
        assert.equal(registration.serviceId, null)
    })
}

test('missing account data fails before an enrollment can be issued', () => {
    for (const invalid of [null, undefined, false, []]) {
        assert.throws(() => Reflect.apply(auth.totp.enroll, auth.totp, [invalid]), InvalidEnrollmentError)
    }
})

test('Scan credentials use an exact service identity instead of labels', () => {
    const module = auth.scan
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
            new Authenticator({ hotpDigits: size }).hotp,
            new Authenticator({ mixedLength: size }).mixed,
            new Authenticator({ letterLength: size }).letters,
            new Authenticator({ totp: TotpProfile.custom({ ...custom, digits: size }) }).totp,
        ]) {
            const registration = module.enroll(account)
            assert.ok(registration.uri.reveal().includes('digits=' + size))
            assert.deepEqual(module.import(registration.uri.reveal()).profile, module.profile)
        }
    })
}

test('exact decimal counter survives URI import, including positions above 2^53', () => {
    const module = auth.hotp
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
    assert.throws(() => auth.totp.import(link), InvalidEnrollmentError)
    assert.throws(() => auth.totp.import(base), InvalidEnrollmentError)
    const trusted = auth.totp.import(link.replace(key, key32))
    assert.ok(trusted.profile.requiresIexKey)
})

test('canonical URIs escape reserved characters and decode each value once', () => {
    const issuer = "O'Reilly!*()"
    const registration = auth.totp.enroll({ issuer, accountName: '  a/%2F?x+y @é\u00a0' })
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
    '&digits=6&period=30&issuer=Example&algorithm=sha1&iex_domain=a.test&extra=1',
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
    assert.throws(
        () => new Authenticator({ hotpDigits: 7 }).hotp.import(hotp + '&counter=0'),
        InvalidEnrollmentError,
    )
    assert.throws(() => auth.ocra.import(base), InvalidEnrollmentError)
    const link = 'iexauth://mixed-v1/example?secret=' + key32
    assert.throws(() => auth.letters.import(link), InvalidEnrollmentError)
    assert.throws(() => new Authenticator({ mixedLength: 7 }).mixed.import(link), InvalidEnrollmentError)
})

/**
 * Fill a synthetic link to a precise byte length using trailing issuer spaces.
 * The reader admits the original link before normalizing these spaces away.
 *
 * @param index Distinct display identity for each entry in the batch.
 * @param length Intended ASCII byte length, including the padding.
 * @returns A complete TOTP link with an independent account label.
 */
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

test('all six formats preserve a canonical search hint independent of the account identity', () => {
    const searchDomain = 'Login.BÜCHER.Example'
    const labeled = { ...account, searchDomain }
    const registrations = [
        auth.totp.enroll(labeled),
        auth.hotp.enroll({ ...labeled, initialCounter: 19n }),
        auth.mixed.enroll(labeled),
        auth.letters.enroll(labeled),
        auth.ocra.enroll(labeled),
        auth.scan.enroll('service', searchDomain),
    ]
    for (const item of registrations) {
        const link = item.uri.reveal()
        assert.ok(link.endsWith('&iex_domain=login.xn--bcher-kva.example'))
        const restored = parser.parse(link)
        assert.equal(restored.searchDomain, 'login.xn--bcher-kva.example')
        assert.equal(restored.serviceId, item.serviceId)
        assert.equal(restored.initialCounter, item.initialCounter)
        assert.ok(restored.uri.reveal() === link)
    }
    assert.equal(parser.parse(base).searchDomain, null)
    const alias = base + '&iex_domain=Login%2EExample.test'
    assert.equal(parser.parse(alias).searchDomain, 'login.example.test')
    assert.throws(() => parser.parseBatch([base, alias]), InvalidEnrollmentError)
    assert.throws(() => parser.parse(alias + '&iex_domain=two.test'), InvalidEnrollmentError)
})

test('a search hint must be a single DNS name on both input paths', () => {
    for (const searchDomain of [
        '',
        '127.0.0.1',
        'http://a.test',
        'a.test/path',
        'a.test\\folder',
        'a..test',
        'a.test.',
        'a.test:443',
        'demo@a.test',
        'a.test?x',
        'a.test#x',
        'a.123',
        'a%2Etest',
        'a.test\n',
        'test',
        '-a.test',
        'a-.test',
        'a_.test',
        'a.b-c',
        'a b.test',
        'ab--c.example',
        'a'.repeat(64) + '.test',
        'b'.repeat(4092) + '.test',
        'é'.repeat(2046) + '.test',
        ['a'.repeat(63), 'b'.repeat(63), 'c'.repeat(63), 'd'.repeat(62)].join('.'),
    ]) {
        assert.throws(() => auth.totp.enroll({ ...account, searchDomain }), InvalidEnrollmentError)
        assert.throws(
            () => parser.parse(base + '&iex_domain=' + encodeURIComponent(searchDomain)),
            InvalidEnrollmentError,
        )
    }
    assert.throws(
        () => auth.totp.enroll({ ...account, searchDomain: '\ud800.test' }),
        InvalidEnrollmentError,
    )
})

test('batch admission applies its item budget to the same immutable sequence that is parsed', () => {
    const links = [base]
    Object.defineProperty(links, 0, {
        /**
         * Model a caller appending to the original list at the first read.
         * An admitted batch retains its original item count.
         */
        get() {
            links.push(sizedLink(2, 200))
            return base
        },
    })
    const entries = parser.parseBatch(links)
    assert.equal(entries.length, 1)
    assert.equal(entries[0]?.accountName, 'demo')
})

test('inspection cannot silently discard a supplied issuer policy from JavaScript', () => {
    assert.throws(
        () => Reflect.apply(parser.parse, parser, [base, TotpProfile.iex()]),
        InvalidEnrollmentError,
    )
})

test('batch inspection rejects an extra policy before processing the first link', () => {
    assert.throws(
        () => Reflect.apply(parser.parseBatch, parser, [[base], TotpProfile.iex()]),
        InvalidEnrollmentError,
    )
})

/*
 * The device checks directionality across the entire hostname. An otherwise
 * valid numeric label must be checked again if any label is right-to-left,
 * including when the caller supplies its already encoded ASCII spelling.
 */
for (const host of ['123.مثال', '123.xn--mgbh0fb', 'shop.123.شبكة', '2026.ישראל', '12ab.إختبار']) {
    test('reject a domain that the device cannot display in both reading directions: ' + host, () => {
        assert.throws(() => auth.totp.enroll({ ...account, searchDomain: host }), InvalidEnrollmentError)
        const link = base + '&iex_domain=' + encodeURIComponent(host)
        assert.throws(() => parser.parse(link), InvalidEnrollmentError)
        assert.throws(() => auth.forProfile(TotpProfile.compatible()).import(link), InvalidEnrollmentError)
    })
}

test('preserve valid international search hints and ordinary numeric subdomains', () => {
    for (const [host, expected] of [
        ['shop.مثال', 'shop.xn--mgbh0fb'],
        ['shop123.شبكة', 'shop123.xn--ngbc5azd'],
        ['123.example', '123.example'],
        ['faß.de', 'xn--fa-hia.de'],
    ] as const) {
        const registration = auth.totp.enroll({ ...account, searchDomain: host })
        assert.equal(registration.searchDomain, expected)
        assert.equal(auth.totp.import(registration.uri.reveal()).searchDomain, expected)
    }
})
