import { deepStrictEqual, strictEqual } from 'node:assert'
import { execFileSync } from 'node:child_process'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { Authenticator, InvalidEnrollmentError, TotpProfile } from '../dist/index.js'

const root = join(import.meta.dirname, '..')
const php = join(root, '..', 'php')
const auth = new Authenticator()
const shortKey = auth.secrets.fromBytes(Buffer.from('12345678901234567890', 'ascii'))
const longKey = auth.secrets.fromBytes(Buffer.from('12345678901234567890123456789012', 'ascii'))

/**
 * Cover every digest, width, text alphabet and period boundary using a single
 * matrix for both implementations. Decimal strings survive JSON above 2^53.
 * All keys come from public RFC examples and stay local to each process.
 *
 * @returns {Generator<object>} Ordered protocol inputs shared by Node and PHP.
 */
function* cases() {
    const times = [
        '0',
        '1',
        '29',
        '30',
        '31',
        '59',
        '60',
        '1234567890',
        '4294967296',
        '20000000000',
        '9007199254740993',
    ]
    for (const digits of [6, 7, 8]) {
        for (const algorithm of ['SHA1', 'SHA256', 'SHA512']) {
            for (const periodSeconds of [1, 30, 45, 4294967295]) {
                for (const seconds of times) {
                    yield { kind: 'totp', algorithm, digits, periodSeconds, seconds }
                }
            }
        }

        for (const kind of ['mixed-v1', 'letters-v1']) {
            for (const seconds of times) {
                yield { kind, length: digits, seconds }
            }
        }
        for (const counter of [...times, '9223372036854775806', '9223372036854775807']) {
            yield { kind: 'hotp', digits, counter }
        }
    }

    const short = shortKey.revealBase32()
    const long = longKey.revealBase32()
    const links = [
        'otpauth://totp/Cafe%CC%81:test+one?secret=' + long + '&issuer=Caf%C3%A9&algorithm=sha256&digits=8',
        'otpauth://totp/Example%3Auser?secret=' + short.toLowerCase(),
        'otpauth://totp/Shop:one%2Ftwo%3F%21%27%28%29%2A?secret=' +
            long +
            '&algorithm=SHA512&period=045&digits=7',
        'otpauth://hotp/demo?counter=9223372036854775806&secret=' + short,
        'iexauth://mixed-v1/Example:demo?secret=' + long + '&digits=6',
        'iexauth://letters-v1/demo?secret=' + long,
        'iexauth://ocra-qn08/Example:demo?secret=' + short,
        'iexauth://scan-v1/demo?secret=' + long,
    ]
    for (const link of links) {
        yield { kind: 'import', link }
        yield { kind: 'import', link: link + '&iex_domain=B%C3%9CCHER.Example' }
    }

    for (const domain of ['shop.مثال', 'shop.xn--mgbh0fb', '123.example', '123.مثال', '123.xn--mgbh0fb']) {
        yield { kind: 'domain', link: links[1] + '&iex_domain=' + encodeURIComponent(domain) }
    }

    for (const seconds of ['39', '40', '159', '160']) {
        for (const row of readFileSync(join(root, 'tests/fixtures/actions.tsv'), 'utf8')
            .trimEnd()
            .split('\n')) {
            const [payload, response] = row.split('\t')
            yield { kind: 'scan', seconds, payload, response }
        }
    }
}

/**
 * Compare both the visible token and the metadata required to consume it.
 * Including the exclusive end prevents identical codes from hiding a period
 * or rounding discrepancy. The final HOTP counter has no usable successor.
 *
 * @param {object} input A synthetic row emitted by the matrix generator.
 * @returns {unknown} A JSON-safe record with all exact positions in decimal.
 */
function evaluate(input) {
    if (input.kind === 'domain') {
        try {
            return auth.enrollment.parse(input.link).searchDomain
        } catch (error) {
            if (error instanceof InvalidEnrollmentError) {
                return false
            }
            throw error
        }
    }
    if (input.kind === 'import') {
        return auth.enrollment.parse(input.link).uri.reveal()
    }
    if (input.kind === 'scan') {
        return auth.scan.verify({
            secret: longKey,
            originalPayload: input.payload,
            expectedServiceId: 'demo',
            response: input.response,
            unixSeconds: BigInt(input.seconds),
        })
    }
    if (input.kind === 'hotp') {
        const module = auth.forProfile({ kind: input.kind, digits: input.digits })
        const counter = BigInt(input.counter)
        const code = module.generate({ secret: shortKey, counter }).reveal()
        if (counter === 9223372036854775807n) {
            return [code, null]
        }
        const match = module.verify({ secret: shortKey, expectedCounter: counter, code })
        return [code, String(match.nextCounter)]
    }

    const profile =
        input.kind === 'totp' ? TotpProfile.custom(input) : { kind: input.kind, length: input.length }
    const module = auth.forProfile(profile)
    const unixSeconds = BigInt(input.seconds)
    const timed = module.generate({ secret: longKey, unixSeconds })
    const code = timed.code.reveal()
    const match = module.verify({ secret: longKey, unixSeconds, code })
    return [
        code,
        String(timed.timeStep),
        String(timed.validFrom),
        String(timed.expiresAt),
        String(match.matchedStep),
    ]
}

for (const name of ['otp.ndjson', 'letters-v1.tsv', 'mixed-v1.tsv', 'actions.tsv']) {
    const reference = readFileSync(join(php, 'tests', 'Fixtures', name))
    const local = readFileSync(join(root, 'tests', 'fixtures', name))
    strictEqual(local.equals(reference), true, 'Unexpected fixture drift in ' + name)
}

const inputs = Array.from(cases())
const stdout = execFileSync('php', [join(import.meta.dirname, 'php-reference.php')], {
    input: JSON.stringify(inputs),
    encoding: 'utf8',
})
const { resources, values: expected } = JSON.parse(stdout)
const localResources = {}

/*
 * Include inherited resource operations and ordinary object methods. Treat
 * PHP profile() and the readonly TypeScript profile field as the same piece
 * of metadata. Only names cross this boundary, never object contents.
 */
for (const [name, resource] of Object.entries(auth)) {
    const members = new Set()
    let current = resource
    while (current !== null && current !== Object.prototype) {
        for (const key of Object.getOwnPropertyNames(current)) {
            if (key !== 'constructor') {
                members.add(key)
            }
        }
        current = Object.getPrototypeOf(current)
    }
    localResources[name] = [...members].sort()
}
deepStrictEqual(localResources, resources, 'PHP and TypeScript resources must expose the same operations.')
const operations = Object.values(localResources)
    .flat()
    .filter((method) => method !== 'profile')
console.log('Matched', operations.length, 'operations on', Object.keys(localResources).length, 'resources.')
strictEqual(expected.length, inputs.length)
for (const [index, input] of inputs.entries()) {
    deepStrictEqual(evaluate(input), expected[index], 'Cross-language case ' + (index + 1))
}
console.log('Verified', inputs.length, 'PHP comparisons and four identical fixture files.')
