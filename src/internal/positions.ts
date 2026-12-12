import { InvalidCounterError, CounterExhaustedError, InvalidTimeError } from '../errors.js'

/** Safe whole numbers are convenient for ordinary clocks. Use bigint for the full signed 64-bit range. */
export type Position = number | bigint
export const maximumPosition = (1n << 63n) - 1n

/** Reject already-rounded JavaScript numbers before converting them to exact integers. */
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

/** Normalize trusted seconds and replay state under the same non-negative integer contract. */
export function timePosition(input: Position): bigint {
    const exact = position(input)
    if (exact === null) {
        throw new InvalidTimeError('Expected an exact non-negative time or step.')
    }
    return exact
}

/** Generation can use the last counter, whereas registration and verification need its successor. */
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
