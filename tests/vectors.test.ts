import { test } from 'node:test'
import assert from 'node:assert/strict'
import { Authenticator, TotpProfile, CounterExhaustedError } from '../src/index.js'
import { rows, referenceSecret, width } from './fixtures.js'

const auth = new Authenticator()

/**
 * Preserve the counter's decimal text before JSON decoding so the final signed 64-bit position
 * survives the round trip. Every fixture covers generation and the corresponding public verifier.
 *
 * @param line One public record from the Rust interoperability example.
 */
function numericRow(line: string): void {
    const exact = line.replace(/"counter":(\d+)/, '"counter":"$1"')
    const row: unknown = JSON.parse(exact)
    assert.ok(typeof row === 'object' && row !== null)
    assert.ok('kind' in row && 'secret_hex' in row && 'code' in row && 'digits' in row)
    assert.ok(
        typeof row.secret_hex === 'string' &&
            typeof row.code === 'string' &&
            typeof row.digits === 'number',
    )
    const secret = auth.secrets.fromBytes(Buffer.from(row.secret_hex, 'hex'))
    const digits = width(row.digits)
    const code = row.code
    if (row.kind === 'hotp') {
        assert.ok('counter' in row && typeof row.counter === 'string')
        const counter = BigInt(row.counter)
        const module = auth.forProfile({ kind: 'hotp', digits })
        assert.equal(module.generate({ secret, counter }).reveal(), code)
        const verify = () => module.verify({ secret, code, expectedCounter: counter })
        if (counter === 9223372036854775807n) {
            assert.throws(verify, CounterExhaustedError)
        } else {
            assert.deepEqual(verify(), { matchedCounter: counter, nextCounter: counter + 1n })
        }
        return
    }

    assert.ok(row.kind === 'totp' && 'period' in row && 'algorithm' in row && 'unix_seconds' in row)
    assert.ok(typeof row.period === 'number' && typeof row.unix_seconds === 'number')
    const algorithm = row.algorithm
    assert.ok(algorithm === 'SHA1' || algorithm === 'SHA256' || algorithm === 'SHA512')
    const profile = TotpProfile.custom({ algorithm, digits, periodSeconds: row.period })
    const module = auth.forProfile(profile)
    const unixSeconds = row.unix_seconds
    const generated = module.generate({ secret, unixSeconds })
    const step = BigInt(unixSeconds) / BigInt(row.period)
    assert.equal(generated.code.reveal(), code)
    assert.equal(generated.validFrom, step * BigInt(row.period))
    assert.equal(generated.expiresAt, (step + 1n) * BigInt(row.period))
    assert.deepEqual(module.verify({ secret, code, unixSeconds }), { matchedStep: step, offsetSteps: 0 })
}

for (const [index, line] of rows('otp.ndjson', 64).entries()) {
    test(`Rust otp.ndjson row ${index + 1}`, () => numericRow(line))
}

for (const [name, count] of [
    ['mixed-v1.tsv', 33],
    ['letters-v1.tsv', 15],
] as const) {
    for (const [index, line] of rows(name, count).entries()) {
        test(`Rust ${name} row ${index + 1}`, () => {
            const [size, time, code] = line.split('\t')
            assert.ok(size && time && code)
            const length = width(Number(size))
            const module =
                name === 'mixed-v1.tsv'
                    ? auth.forProfile({ kind: 'mixed-v1', length })
                    : auth.forProfile({ kind: 'letters-v1', length })
            const input = { secret: referenceSecret(), unixSeconds: BigInt(time) }
            assert.equal(module.generate(input).code.reveal(), code)
            assert.equal(module.verify({ ...input, code })?.matchedStep, BigInt(time) / 30n)
            assert.equal(module.verify({ ...input, code: code.toLowerCase() }), null)
        })
    }
}

const actions = rows('actions.tsv', 7)
actions.push('IEX-SIGN-1|demo|PAY|45.12|USD|A-24|0123456789abcdef0123456789abcdef|160\t92618646')
for (const [index, line] of actions.entries()) {
    test(`Scan signed operation ${index + 1}`, () => {
        const [originalPayload, response] = line.split('\t')
        assert.ok(originalPayload && response)
        const scan = auth.scan
        const input = {
            secret: referenceSecret(),
            originalPayload,
            expectedServiceId: 'demo',
            response,
            unixSeconds: 40,
        }
        assert.equal(scan.verify(input), true)
        assert.equal(scan.verify({ ...input, unixSeconds: 159 }), true)
        assert.equal(scan.verify({ ...input, unixSeconds: 160 }), false)
        assert.equal(scan.verify({ ...input, unixSeconds: 39 }), false)
        assert.equal(scan.verify({ ...input, expectedServiceId: 'other' }), false)
        assert.equal(
            scan.verify({ ...input, originalPayload: originalPayload.replace('01234567', '11234567') }),
            false,
        )
    })
}

const answers = [
    '237653',
    '243178',
    '653583',
    '740991',
    '608993',
    '388898',
    '816933',
    '224598',
    '750600',
    '294470',
]
for (const [digit, response] of answers.entries()) {
    test(`RFC 6287 QN08 question ${digit}`, () => {
        const question = String(digit).repeat(8)
        const input = { secret: referenceSecret(20), question, response }
        assert.equal(auth.ocra.verify(input), true)
        assert.equal(auth.ocra.verify({ ...input, response: response + ' ' }), false)
    })
}
