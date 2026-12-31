import { test } from 'node:test'
import assert from 'node:assert/strict'
import { createHmac } from 'node:crypto'
import { Authenticator, InvalidChallengeError } from '../src/index.js'
import { referenceSecret } from './fixtures.js'

const auth = new Authenticator()

const scan = auth.scan
const context = { serviceId: 'demo', unixSeconds: 40, expiresAt: 160 }
const payment = { ...context, amount: '45.1200', asset: 'USD', recipient: 'A-24' }

/**
 * Check arbitrary nonces using the published example key and the complete original payload.
 * This reference uses its own truncation expression so changing the SDK formatter also has
 * to agree with the operation bytes checked in the independent Rust fixture suite.
 *
 * @param payload Exact action text including a synthetic or generated nonce and deadline.
 * @returns The eight-digit response for the public example key.
 */
function expectedResponse(payload: string): string {
    const digest = createHmac('sha256', '12345678901234567890123456789012').update(payload, 'utf8').digest()
    const offset = digest.readUInt8(31) % 16
    const positive = digest.readUInt32BE(offset) % 2147483648
    return String(positive % 100000000).padStart(8, '0')
}

const operations = [
    ['IEX-SIGN-1|demo|PAY|45.1200|USD|A-24', () => scan.forPayment(payment)],
    [
        'IEX-SIGN-2|demo|WITHDRAW|0.01|BTC|wallet',
        () => scan.forWithdrawal({ ...context, amount: '0.01', asset: 'BTC', destination: 'wallet' }),
    ],
    [
        'IEX-SIGN-2|demo|PAYOUT|SET|IBAN|DE123',
        () => scan.forPayoutDestinationChange({ ...context, type: 'IBAN', destination: 'DE123' }),
    ],
    [
        'IEX-SIGN-2|demo|SECURITY|ENABLE|MFA|demo',
        () => scan.forSecurityChange({ ...context, action: 'ENABLE', feature: 'MFA' }),
    ],
    [
        'IEX-SIGN-2|demo|ADMIN|GRANT|EDITOR|demo-user',
        () => scan.forRoleChange({ ...context, action: 'GRANT', role: 'EDITOR', userId: 'demo-user' }),
    ],
] as const

for (const [prefix, issue] of operations) {
    test('issue and verify ' + prefix, () => {
        const originalPayload = issue().revealPayload()
        const parts = originalPayload.split('|')
        assert.equal(parts.slice(0, 6).join('|'), prefix)
        assert.ok(/^[0-9a-f]{32}$/.test(parts[6] ?? ''), 'Expected a 16-byte hexadecimal nonce.')
        assert.equal(parts[7], '160')
        assert.ok(originalPayload !== issue().revealPayload(), 'Each issuance must use a fresh nonce.')
        const input = {
            secret: referenceSecret(),
            originalPayload,
            expectedServiceId: 'demo',
            unixSeconds: 40,
            response: expectedResponse(originalPayload),
        }
        assert.equal(scan.verify(input), true)
        assert.equal(scan.verify(input), true)
        assert.equal(scan.verify({ ...input, response: input.response + ' ' }), false)
        assert.equal(scan.verify({ ...input, unixSeconds: -1 }), false)
    })
}
for (const amount of [
    '',
    '0',
    '0.00',
    '00.01',
    '-1',
    '1e3',
    '1.',
    '0.0000000000000000001',
    '1234567890123456789',
    '1\n',
    ' 12',
    '.01',
    '12,3',
]) {
    test(`reject invalid decimal amount ${JSON.stringify(amount)}`, () => {
        assert.throws(() => scan.forPayment({ ...payment, amount }), InvalidChallengeError)
    })
}
for (const overrides of [
    { serviceId: 'x|y' },
    { serviceId: 'a'.repeat(97) },
    { asset: 'btc' },
    { asset: 'Z' },
    { asset: 'A'.repeat(13) },
    { unixSeconds: 39 },
    { unixSeconds: 160 },
    { unixSeconds: -1 },
    { expiresAt: 160.1 },
    { expiresAt: 2 ** 53 },
    { recipient: '' },
    { recipient: 'a:b' },
]) {
    test('reject invalid operation ' + JSON.stringify(overrides), () => {
        assert.throws(() => scan.forPayment({ ...payment, ...overrides }), InvalidChallengeError)
    })
}
test('exact 64-bit expiry and maximum positive decimal precision survive rendering', () => {
    const expiresAt = 9223372036854775807n
    const amount = '123456789012345678.123456789012345678'
    const command = { ...payment, amount, expiresAt, unixSeconds: expiresAt - 120n }
    const originalPayload = scan.forPayment(command).revealPayload()
    assert.ok(originalPayload.includes('|' + amount + '|'))
    assert.equal(
        scan.verify({
            secret: referenceSecret(),
            expectedServiceId: 'demo',
            originalPayload,
            unixSeconds: command.unixSeconds,
            response: expectedResponse(originalPayload),
        }),
        true,
    )
})
const nonce = '0123456789abcdef0123456789abcdef'
const suffix = '|' + nonce + '|160'
const invalid = [
    'IEX-SIGN-1|demo|WITHDRAW|1|USD|id' + suffix,
    'IEX-SIGN-2|demo|PAY|1|USD|id' + suffix,
    'IEX-SIGN-2|demo|ADMIN|REVOKE|OTHER|user' + suffix,
    'IEX-SIGN-2|demo|SECURITY|ENABLE|PASSKEY|other' + suffix,
    'IEX-SIGN-2|demo|SECURITY|OTHER|MFA|demo' + suffix,
    'IEX-SIGN-2|demo|PAYOUT|SET|CARD|bank' + suffix,
    'IEX-SIGN-2|demo|OTHER|45.12|USD|id' + suffix,
    'IEX-SIGN-1|demo|PAY|45.12|USD|id' + suffix + '|extra',
    'IEX-SIGN-1|demo|PAY|45.12|USD|id' + suffix.toUpperCase(),
    'IEX-SIGN-1|demo|PAY|45.12|USD|id' + suffix.replace('160', '0160'),
    'IEX-SIGN-1|demo|PAY|45.12|USD|id' + suffix.replace('160', '9223372036854775808'),
    'IEX-SIGN-1|demo|PAY|45.12|USD|' + suffix,
    'IEX-SIGN-1|demo|PAY|0.0|USD|id' + suffix,
    'x'.repeat(385),
]
for (const [index, originalPayload] of invalid.entries()) {
    test(`reject malformed Scan payload ${index + 1} independently of response bytes`, () => {
        const response = expectedResponse(originalPayload)
        assert.equal(
            scan.verify({
                secret: referenceSecret(),
                originalPayload,
                expectedServiceId: 'demo',
                response,
                unixSeconds: 40,
            }),
            false,
        )
    })
}
for (const question of ['', '0', '0000000', '00000000 ', '00000000\n', 'abcdefgh', '００００００００']) {
    test(`OCRA preserves question width and alphabet ${JSON.stringify(question)}`, () => {
        assert.equal(auth.ocra.verify({ secret: referenceSecret(20), question, response: '237653' }), false)
    })
}

test('a feature change captures the service once for both encoded identifiers', () => {
    let reads = 0
    const challenge = scan.forSecurityChange({
        ...context,
        get serviceId() {
            reads += 1
            return reads === 1 ? 'demo' : 'changed'
        },
        action: 'DISABLE',
        feature: 'PASSKEY',
    })

    assert.equal(reads, 1)
    assert.match(challenge.revealPayload(), /^IEX-SIGN-2\|demo\|SECURITY\|DISABLE\|PASSKEY\|demo\|/)
})
