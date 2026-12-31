import { InvalidCounterError, CounterExhaustedError, InvalidTimeError } from '../errors.js'

/**
 * Accept safe JavaScript integers for common timestamps and bigint for larger values.
 * Counters, steps and seconds always leave the SDK as bigint to preserve the full
 * non-negative signed 64-bit range shared with the PHP verifier.
 */
export type Position = number | bigint

/**
 * The wire format uses eight bytes. The supported application range ends at 2^63 − 1
 * so every position can also be represented by a signed 64-bit persistence field.
 */
export const maximumPosition = (1n << 63n) - 1n

/**
 * Convert only inputs whose original integer value is still exact. A rounded number
 * cannot be repaired by a later bigint conversion. The non-throwing result allows
 * Scan verification to reject an invalid deadline as an ordinary mismatch.
 *
 * @param input A timestamp, step or counter supplied by the host.
 * @returns The exact position or null for an unsafe number or unsupported value.
 */
export function position(input: Position): bigint | null {
    if (typeof input !== 'bigint' && !Number.isSafeInteger(input)) {
        return null
    }

    const exact = BigInt(input)
    if (exact < 0n || exact > maximumPosition) {
        return null
    }

    return exact
}

/**
 * Enforce the same non-negative integer domain for clock samples and replay history.
 * A step of zero represents a consumed first interval, so callers handle missing
 * history separately before invoking this function.
 *
 * @param input Whole Unix seconds or the highest previously accepted time step.
 * @returns A value suitable for integer division and comparison with candidate steps.
 * @throws InvalidTimeError when the supplied value cannot be represented exactly.
 */
export function timePosition(input: Position): bigint {
    const exact = position(input)
    if (exact === null) {
        throw new InvalidTimeError('Expected an exact non-negative time or step.')
    }

    return exact
}

/**
 * Check an event position before deriving its moving factor. Generation can use
 * the final counter. Enrollment and verification require room for a subsequent event.
 *
 * @param input Starting, expected or requested HOTP event position.
 * @param requireSuccessor Whether the current operation must be able to advance the counter.
 * @returns The validated absolute counter, including zero.
 * @throws InvalidCounterError for a negative, rounded or unrepresentable position.
 * @throws CounterExhaustedError if a required successor would exceed the integer range.
 */
export function counterPosition(input: Position, requireSuccessor: boolean): bigint {
    const exact = position(input)
    if (exact === null) {
        throw new InvalidCounterError('Expected an exact non-negative counter.')
    }
    if (requireSuccessor && exact === maximumPosition) {
        throw new CounterExhaustedError('The HOTP counter is exhausted.')
    }

    return exact
}
