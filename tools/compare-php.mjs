import { execFileSync } from 'node:child_process'
import { deepStrictEqual, strictEqual } from 'node:assert'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { Authenticator, TotpProfile } from '../dist/index.js'

const root = join(import.meta.dirname, '..')
const php = join(root, '..', 'php')
for (const name of ['otp.ndjson', 'letters-v1.tsv', 'mixed-v1.tsv', 'actions.tsv']) {
    const reference = readFileSync(join(php, 'tests', 'Fixtures', name))
    const local = readFileSync(join(root, 'tests', 'fixtures', name))
    strictEqual(local.equals(reference), true, 'Unexpected fixture drift in ' + name)
}

// Keep numeric inputs above 2^53 exact in both runtimes. Only public test bytes cross the process boundary.
const shortKey = Authenticator.secrets().fromBytes(Buffer.from('12345678901234567890'))
const longKey = Authenticator.secrets().fromBytes(Buffer.from('12345678901234567890123456789012'))
const times = [0, 1, 29, 30, 31, 59, 60, 1234567890, 4294967296, 20000000000, 9007199254740993n]
const actual = []
for (const digits of [6, 7, 8]) {
    for (const algorithm of ['SHA1', 'SHA256', 'SHA512']) {
        for (const periodSeconds of [1, 30, 45, 4294967295]) {
            const module = Authenticator.totp(TotpProfile.custom({ algorithm, digits, periodSeconds }))
            for (const unixSeconds of times) {
                const timed = module.generate({ secret: longKey, unixSeconds })
                actual.push([
                    timed.code.reveal(),
                    String(timed.timeStep),
                    String(timed.validFrom),
                    String(timed.expiresAt),
                ])
            }
        }
    }
    for (const module of [Authenticator.mixedCodes(digits), Authenticator.letterCodes(digits)]) {
        for (const unixSeconds of times) {
            actual.push(module.generate({ secret: longKey, unixSeconds }).code.reveal())
        }
    }
    for (const counter of [...times, 9223372036854775806n, 9223372036854775807n]) {
        actual.push(Authenticator.hotp(digits).generate({ secret: shortKey, counter }).reveal())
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
    actual.push(Authenticator.enrollmentUris().parse(link).uri.reveal())
}
const reference = execFileSync('php', ['-n', join(import.meta.dirname, 'php-reference.php')], {
    input: links.join('\n') + '\n',
    encoding: 'utf8',
})
const expected = JSON.parse(reference)
strictEqual(expected.length, actual.length)
for (const [index, item] of actual.entries()) {
    deepStrictEqual(item, expected[index], 'Cross-language case ' + (index + 1))
}
console.log('Verified', actual.length, 'PHP comparisons and four identical fixture files.')
