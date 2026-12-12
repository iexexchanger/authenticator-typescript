import { Credential, issueAccount } from '../enrollment/credential.js'
import type { Enrollment, Account } from '../enrollment/registration.js'
import { InvalidProfileError } from '../errors.js'
import { requireRequest } from '../internal/input.js'
import { counterPosition, maximumPosition, type Position } from '../internal/positions.js'
import { SensitiveText } from '../internal/sensitive.js'
import { codeWidth, type HotpProfile, type CodeWidth } from '../profiles.js'
import { validateKey, type SharedSecret } from '../secrets/secret.js'
import { hotpAt, matches } from './calculator.js'

/** An issuer may provision a nonzero position. New registrations default to zero. */
export interface CounterAccount extends Account {
    readonly initialCounter?: Position
}

/** A single device key and its exact event counter, independent of wall-clock time. */
export interface CounterInput {
    readonly secret: SharedSecret
    readonly counter: Position
}

/** The first unconsumed position and up to ten additional positions to search for resynchronization. */
export interface CounterVerification {
    readonly secret: SharedSecret
    readonly code: string
    readonly expectedCounter: Position
    readonly lookAhead?: number
}

/** Replace the stored expected position with nextCounter only if it has not changed concurrently. */
export interface CounterMatch {
    readonly matchedCounter: bigint
    readonly nextCounter: bigint
}

/** Verification-only boundary for a host that owns the HOTP counter. */
export interface CounterBasedCodeVerifier {
    /** Require a unique matching position before proposing a successor. */
    verify(input: CounterVerification): CounterMatch | null
}

/** RFC 4226 issuance, generation and verification without persistent counter state. */
export class Hotp extends Credential<HotpProfile> implements CounterBasedCodeVerifier {
    /** Select one width for issuance and all future checks. */
    constructor(digits: CodeWidth) {
        super({ kind: 'hotp', digits: codeWidth(digits) })
    }

    /**
     * Include the initial counter in the canonical link, even when it is zero.
     *
     * @param account Issuer, account label and optional starting counter.
     * @returns A registration with a fresh 20-byte key and a canonical counter.
     * @throws InvalidCounterError for an invalid or exhausted position.
     * @throws InvalidEnrollmentError for an invalid account identity.
     */
    enroll(account: CounterAccount): Enrollment<HotpProfile> {
        const initialCounter = account?.initialCounter
        const start = initialCounter === undefined ? 0 : initialCounter
        return issueAccount(this.profile, account, start)
    }

    /**
     * Generate at any representable position, including the final signed 64-bit value.
     *
     * @param input Original key and exact position supplied by the application.
     * @returns A fixed-width token preserving all leading zeroes.
     * @throws InvalidInputError if the request is missing or is not an object.
     * @throws InvalidCounterError for a negative, rounded or oversized position.
     */
    generate(input: CounterInput): SensitiveText {
        requireRequest(input)
        const { secret, counter } = input
        validateKey(secret, this.profile)
        const position = counterPosition(counter, false)
        return new SensitiveText(hotpAt(secret, position, this.profile.digits))
    }

    /**
     * Evaluate the complete range. Multiple matching counters cannot yield a unique successor.
     *
     * @param input Key, original token, first usable counter and optional tolerance.
     * @returns A match and successor, or null for a mismatch or collision.
     * @throws InvalidInputError if the request is missing or is not an object.
     * @throws CounterExhaustedError when the supplied position cannot advance.
     * @throws InvalidProfileError for a look-ahead outside zero through ten.
     */
    verify(input: CounterVerification): CounterMatch | null {
        requireRequest(input)
        const { secret, code, expectedCounter, lookAhead = 0 } = input
        validateKey(secret, this.profile)
        const first = counterPosition(expectedCounter, true)
        if (!Number.isInteger(lookAhead) || lookAhead < 0 || lookAhead > 10) {
            throw new InvalidProfileError('HOTP look-ahead must be 0 to 10 whole positions.')
        }
        if (typeof code !== 'string' || code.length !== this.profile.digits) {
            return null
        }
        const requestedEnd = first + BigInt(lookAhead)
        const last = requestedEnd >= maximumPosition ? maximumPosition - 1n : requestedEnd
        let matchedCounter: bigint | null = null
        let ambiguous = false
        for (let counter = first; counter <= last; counter++) {
            const expected = hotpAt(secret, counter, this.profile.digits)
            if (!matches(expected, code)) {
                continue
            }
            if (matchedCounter !== null) {
                ambiguous = true
            }
            matchedCounter = counter
        }
        if (ambiguous || matchedCounter === null) {
            return null
        }
        return Object.freeze({ matchedCounter, nextCounter: matchedCounter + 1n })
    }
}
