import { InvalidProfileError, TimeOverflowError } from '../../errors.js'
import type { TimedProfile } from '../../profiles.js'
import { validateKey, type SharedSecret } from '../../secrets/secret.js'
import { counterPosition, maximumPosition, timePosition, type Position } from '../positions.js'
import type { Positions } from './matching.js'

/**
 * Keep one trusted time sample and its arithmetic limit together for the duration
 * of a calculation. Every step through lastComplete has a representable exclusive end.
 */
interface Interval {
    readonly step: bigint
    readonly period: bigint
    readonly lastComplete: bigint
}

/**
 * Determine the current interval without reading a system clock. Subtract one whole
 * period from the maximum second before division to exclude a partial final interval.
 * Both token generation and verification use this same boundary.
 *
 * @param profile Numeric issuer settings or a text profile with a 30-second period.
 * @param secret Key checked before any candidate generation.
 * @param seconds One trusted Unix second, including zero at the epoch.
 * @returns Exact period in seconds and absolute current and final complete steps.
 * @throws InvalidTimeError for a negative, rounded or oversized time.
 * @throws InvalidSecretError for a key incompatible with the selected profile.
 * @throws TimeOverflowError when the current interval would expire beyond the supported range.
 */
export function interval(profile: TimedProfile, secret: SharedSecret, seconds: Position): Interval {
    const unixSeconds = timePosition(seconds)
    validateKey(secret, profile)

    const period = profile.kind === 'totp' ? BigInt(profile.periodSeconds) : 30n
    const step = unixSeconds / period
    const lastComplete = (maximumPosition - period) / period
    if (step > lastComplete) {
        throw new TimeOverflowError('The interval has no representable exclusive end.')
    }

    return { step, period, lastComplete }
}

/**
 * Validate one side of the time window independently. An omitted direction checks
 * no neighboring intervals, even when the opposite direction permits clock skew.
 *
 * @param steps Requested count of adjacent intervals on one side.
 * @returns An exact integer suitable for step arithmetic.
 * @throws InvalidProfileError for fractional or out-of-range tolerances.
 */
function drift(steps: number | undefined): bigint {
    if (steps === undefined) {
        return 0n
    }
    if (!Number.isInteger(steps) || steps < 0 || steps > 2) {
        throw new InvalidProfileError('Drift must be 0 to 2 whole steps.')
    }

    return BigInt(steps)
}

/**
 * Clip clock skew to complete intervals. A request near the epoch may have fewer
 * past steps, while a request near the final interval may have fewer future steps.
 * The window never expands on one side to compensate for clipping on the other.
 *
 * @param current Checked interval for the server's clock sample.
 * @param pastSteps Number of preceding steps allowed by the host.
 * @param futureSteps Number of subsequent steps allowed independently.
 * @returns The inclusive range of at most five candidate steps.
 * @throws InvalidProfileError when either drift allowance is invalid.
 */
export function timeWindow(current: Interval, pastSteps?: number, futureSteps?: number): Positions {
    const earliest = current.step - drift(pastSteps)
    const latest = current.step + drift(futureSteps)
    return {
        first: earliest < 0n ? 0n : earliest,
        last: latest > current.lastComplete ? current.lastComplete : latest,
    }
}

/**
 * Bound resynchronization to counters that can be consumed. The final integer is
 * a valid next counter, but accepting a code there would leave no representable
 * successor. The requested range is therefore clipped one position earlier.
 *
 * @param expectedCounter First position allowed by the host's stored counter.
 * @param lookAhead Number of additional events to examine in increasing order.
 * @returns An inclusive range with at least one and at most eleven positions.
 * @throws InvalidCounterError for a position outside the exact supported range.
 * @throws CounterExhaustedError if the expected position has no successor.
 * @throws InvalidProfileError if the requested look-ahead is not a whole number from zero to ten.
 */
export function counterWindow(expectedCounter: Position, lookAhead: number): Positions {
    const first = counterPosition(expectedCounter, true)
    if (!Number.isInteger(lookAhead) || lookAhead < 0 || lookAhead > 10) {
        throw new InvalidProfileError('HOTP look-ahead must be 0 to 10 whole positions.')
    }

    const requestedEnd = first + BigInt(lookAhead)
    const last = requestedEnd >= maximumPosition ? maximumPosition - 1n : requestedEnd
    return { first, last }
}
