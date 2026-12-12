import { readFileSync } from 'node:fs'
import { strict as assert } from 'node:assert'
import { Authenticator, type CodeWidth } from '../src/index.js'

/** Preserve the exact public fixture bytes. The keys are the RFC 4226 and RFC 6238 examples. */
export function referenceSecret(size: 20 | 32 = 32) {
    const bytes = Buffer.from('12345678901234567890123456789012', 'ascii')
    return Authenticator.secrets().fromBytes(bytes.subarray(0, size))
}

/** Keep stable line numbers so failures can be replayed against the pinned Rust revision. */
export function rows(name: string, expectedCount: number) {
    const lines = readFileSync('tests/fixtures/' + name, 'utf8')
        .trimEnd()
        .split('\n')
    assert.equal(lines.length, expectedCount)
    return lines
}

export function width(input: number): CodeWidth {
    assert.ok(input === 6 || input === 7 || input === 8)
    return input
}
