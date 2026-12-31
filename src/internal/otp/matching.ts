import { timingSafeEqual } from 'node:crypto'
import type { CodeWidth } from '../../profiles.js'

/**
 * Describe an inclusive range of positions, expressed in steps for timed codes
 * or event counters for HOTP. A single match has identical first and last values.
 * Looking at both endpoints allows each protocol to set its own collision policy.
 */
export interface Positions {
    readonly first: bigint
    readonly last: bigint
}

/**
 * Admit an exact-width ASCII response before evaluating any candidates.
 * A JavaScript string of the correct length may still contain multibyte characters.
 * Encode once and reuse the bounded bytes across the entire search window.
 *
 * @param submitted Original caller text, with no trimming or normalization.
 * @param width Number of ASCII symbols fixed by the credential profile.
 * @returns Bytes suitable for equal-length comparison, or null for malformed input.
 */
export function submittedToken(submitted: unknown, width: CodeWidth): Buffer | null {
    if (typeof submitted !== 'string' || submitted.length !== width) {
        return null
    }

    const bytes = Buffer.from(submitted, 'utf8')
    return bytes.length === width ? bytes : null
}

/**
 * Compare equal-length token bytes without interpreting numbers or folding case.
 * The caller uses the same profile width both for admission and for generation.
 *
 * @param expected Fixed-width ASCII token computed from trusted protocol values.
 * @param submitted Bytes admitted by submittedToken for the same profile.
 * @returns True only when the two complete tokens are identical.
 */
export function matches(expected: string, submitted: Buffer): boolean {
    return timingSafeEqual(Buffer.from(expected, 'ascii'), submitted)
}

/**
 * Evaluate every candidate in increasing order, even after the first successful
 * comparison. Timed verification must detect a match in previously consumed history.
 * Counter verification must distinguish a unique answer from two possible successors.
 *
 * @param range Inclusive bounds clipped by the protocol before entering this loop.
 * @param submitted Response bytes admitted for the selected profile width.
 * @param calculate Internal deterministic calculator for one absolute position.
 * @returns Earliest and latest matching positions, or null when none matched.
 * @throws CodeGenerationError if a candidate cannot be calculated. Partial matches are discarded.
 */
export function matchingPositions(
    range: Positions,
    submitted: Buffer,
    calculate: (position: bigint) => string,
): Positions | null {
    let first: bigint | null = null
    let last: bigint | null = null

    for (let position = range.first; position <= range.last; position++) {
        const expected = calculate(position)
        if (matches(expected, submitted)) {
            first ??= position
            last = position
        }
    }

    if (first === null || last === null) {
        return null
    }

    return { first, last }
}
