import { readFileSync } from 'node:fs'
import { strict as assert } from 'node:assert'
import { Authenticator, type CodeWidth } from '../src/index.js'

const auth = new Authenticator()

/**
 * Select the public RFC 4226 or RFC 6238 fixture by decoded byte length.
 *
 * Each call imports a fresh view so that no test can change the key material
 * used by a later timing or counter scenario.
 */
export function referenceSecret(size: 20 | 32 = 32) {
    const bytes = Buffer.from('12345678901234567890123456789012', 'ascii')
    return auth.secrets.fromBytes(bytes.subarray(0, size))
}

/**
 * Preserve the fixture order from the pinned Rust revision. An unexpected line
 * count indicates that the reference corpus changed and needs explicit review.
 */
export function rows(name: string, expectedCount: number) {
    const lines = readFileSync('tests/fixtures/' + name, 'utf8')
        .trimEnd()
        .split('\n')
    assert.equal(lines.length, expectedCount)
    return lines
}

/**
 * Narrow a numeric field only after checking the fixture grammar.
 * This keeps a malformed row from silently selecting a default display width.
 */
export function width(input: number): CodeWidth {
    assert.ok(input === 6 || input === 7 || input === 8)
    return input
}
