import { Credential, issueAccount } from '../enrollment/credential.js'
import type { Enrollment, Account } from '../enrollment/registration.js'
import { requireRequest } from '../internal/input.js'
import { hotpAt } from '../internal/otp/calculator.js'
import { matchingPositions, submittedToken } from '../internal/otp/matching.js'
import { counterWindow } from '../internal/otp/windows.js'
import { counterPosition, type Position } from '../internal/positions.js'
import { SensitiveText } from '../internal/sensitive.js'
import { codeWidth, type HotpProfile, type CodeWidth } from '../profiles.js'
import { validateKey, type SharedSecret } from '../secrets/secret.js'

/**
 * Choose the starting event shared with the device. Omit initialCounter for a new
 * zero-based registration. The canonical URI always contains the starting position.
 */
export interface CounterAccount extends Account {
    readonly initialCounter?: Position
}

/**
 * Compute one token at a specific event without advancing the caller's state.
 * Use bigint when the position exceeds the exact JavaScript number range.
 */
export interface CounterInput {
    readonly secret: SharedSecret
    readonly counter: Position
}

/**
 * Search from the first unused counter stored for this credential. Set lookAhead
 * to a whole number from zero to ten when the device may have skipped events.
 * Preserve the displayed token as text, including leading zeroes.
 */
export interface CounterVerification {
    readonly secret: SharedSecret
    readonly code: string
    readonly expectedCounter: Position
    readonly lookAhead?: number
}

/**
 * Advance the stored position to nextCounter only if it still equals the expected
 * counter checked by this call. Resynchronization skips intermediate positions,
 * so the successor always follows the actual matchedCounter.
 */
export interface CounterMatch {
    readonly matchedCounter: bigint
    readonly nextCounter: bigint
}

/**
 * A handler can depend on this narrow contract to check an existing device.
 * The host owns the credential, the stored counter and the atomic update after a match.
 */
export interface CounterBasedCodeVerifier {
    /**
     * Search the permitted positions and require one unambiguous successor.
     *
     * @param input Stored position, original submission and optional resynchronization budget.
     * @returns A proposed atomic update, or null for a mismatch or collision.
     * @throws AuthenticatorError for invalid inputs, an exhausted counter or a provider failure.
     */
    verify(input: CounterVerification): CounterMatch | null
}

/**
 * Implement RFC 4226 using one immutable display width and SHA-1.
 * A reusable resource never holds a counter, key or previous verification result.
 * Issuance, generation and verification take their own explicit event positions.
 */
export class Hotp extends Credential<HotpProfile> implements CounterBasedCodeVerifier {
    /**
     * Bind the decimal width once for issuance and every subsequent calculation.
     *
     * @param digits Display width, including leading zeroes.
     * @throws InvalidProfileError for any width outside six through eight.
     */
    constructor(digits: CodeWidth) {
        super({ kind: 'hotp', digits: codeWidth(digits) })
    }

    /**
     * Provision one fresh device with its exact starting counter. Keep the pending
     * credential until the first proof consumes an event from that same key.
     *
     * @param account Issuer, account label and optional starting counter and search domain.
     * @returns A registration with a fresh 20-byte key and a canonical counter.
     * @throws InvalidCounterError for an invalid or exhausted position.
     * @throws InvalidEnrollmentError for an invalid account identity.
     * @throws CodeGenerationError when fresh key material cannot be issued.
     */
    enroll(account: CounterAccount): Enrollment<HotpProfile> {
        const initialCounter = account?.initialCounter
        const start = initialCounter === undefined ? 0 : initialCounter
        return issueAccount(this.profile, account, start)
    }

    /**
     * Generate at any representable position, including the final signed 64-bit value.
     * No successor is required until the token is presented for verification.
     *
     * @param input Original key and exact position supplied by the application.
     * @returns A protected fixed-width token preserving all leading zeroes.
     * @throws InvalidInputError if the request is missing or is not an object.
     * @throws InvalidCounterError for a negative, rounded or oversized position.
     * @throws InvalidSecretError if the caller has not supplied a valid key.
     * @throws CodeGenerationError if the local HMAC provider fails.
     */
    generate(input: CounterInput): SensitiveText {
        requireRequest(input)
        const { secret, counter } = input
        validateKey(secret, this.profile)
        const position = counterPosition(counter, false)

        return new SensitiveText(hotpAt(secret, position, this.profile.digits))
    }

    /**
     * Evaluate all permitted positions. A collision leaves two possible successors,
     * so even a match at the first position cannot end the search early.
     *
     * @param input Key, exact token, first usable counter and optional tolerance.
     * @returns A unique match and successor, or null for a mismatch or collision.
     * @throws InvalidInputError if the request is missing or is not an object.
     * @throws InvalidSecretError if the caller has not supplied a valid key.
     * @throws InvalidCounterError for a negative, rounded or oversized position.
     * @throws CounterExhaustedError when the supplied position cannot advance.
     * @throws InvalidProfileError for a look-ahead outside zero through ten.
     * @throws CodeGenerationError if any candidate cannot be computed.
     */
    verify(input: CounterVerification): CounterMatch | null {
        requireRequest(input)
        const { secret, code, expectedCounter, lookAhead = 0 } = input
        validateKey(secret, this.profile)
        const range = counterWindow(expectedCounter, lookAhead)
        const token = submittedToken(code, this.profile.digits)
        if (token === null) {
            return null
        }

        const matches = matchingPositions(range, token, (counter) =>
            hotpAt(secret, counter, this.profile.digits),
        )
        if (matches === null || matches.first !== matches.last) {
            return null
        }

        return Object.freeze({
            matchedCounter: matches.first,
            nextCounter: matches.first + 1n,
        })
    }
}
