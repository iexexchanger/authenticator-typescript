import { AccountCredential } from '../enrollment/credential.js'
import { InvalidProfileError } from '../errors.js'
import { isRequestObject, requireRequest } from '../internal/input.js'
import { timedAt } from '../internal/otp/calculator.js'
import { matchingPositions, submittedToken } from '../internal/otp/matching.js'
import { interval, timeWindow } from '../internal/otp/windows.js'
import { timePosition, type Position } from '../internal/positions.js'
import { Redacted, SensitiveText } from '../internal/sensitive.js'
import type { TimedProfile } from '../profiles.js'
import type { SharedSecret } from '../secrets/secret.js'

/**
 * Supply one credential and a trusted sample of whole Unix seconds.
 * The selected resource holds the issuer profile. No device timestamp or
 * ambient system clock participates in the calculation.
 */
export interface TimedInput {
    readonly secret: SharedSecret
    readonly unixSeconds: Position
}

/**
 * Allow zero, one or two neighboring steps in each direction independently.
 * An omitted direction defaults to zero. Keep these tolerances under issuer control
 * because each additional step admits another token in the same verification attempt.
 */
export interface TimeStepWindow {
    readonly pastSteps?: number
    readonly futureSteps?: number
}

/**
 * Pass the displayed token verbatim, preserving leading zeroes and uppercase letters.
 * Supply the highest accepted step for this particular registration when available.
 * Both undefined and null mean there is no history, while zero is a real step.
 */
export interface TimedVerification extends TimedInput {
    readonly code: string
    readonly window?: TimeStepWindow
    readonly lastAcceptedStep?: Position | null
}

/**
 * Pair a protected token with its absolute moving factor and half-open validity interval.
 * The token is valid from validFrom through the second before expiresAt. Keep the
 * explicitly revealed code out of logs, serialized responses and exception details.
 */
export class TimedCode extends Redacted {
    readonly code: SensitiveText
    readonly timeStep: bigint
    readonly validFrom: bigint
    readonly expiresAt: bigint

    /**
     * Derive both interval boundaries from the same validated step. The caller has
     * already established that the exclusive end is a representable Unix second.
     *
     * @param code Protected fixed-width result for this exact step.
     * @param timeStep Absolute step containing the supplied clock sample.
     * @param period Whole seconds per step under the enrolled profile.
     */
    constructor(code: SensitiveText, timeStep: bigint, period: bigint) {
        super()
        this.code = code
        this.timeStep = timeStep
        this.validFrom = timeStep * period
        this.expiresAt = this.validFrom + period
        Object.freeze(this)
    }
}

/**
 * Report the absolute step to consume and its signed offset from the server's step.
 * A negative offset identifies a past interval. Persist matchedStep only if the
 * credential is still active and the stored step is still lower.
 */
export interface TimeStepMatch {
    readonly matchedStep: bigint
    readonly offsetSteps: number
}

/**
 * Provide a sign-in handler with only the verification operation for its issuer profile.
 * A successful comparison does not coordinate concurrent attempts or update replay state.
 */
export interface TimeBasedCodeVerifier {
    /**
     * Compare a token within the issuer-selected window, honoring supplied replay history.
     *
     * @param input Key, displayed token, trusted clock sample and optional verification policy.
     * @returns A proposed step to consume atomically or null for a rejected submission.
     * @throws AuthenticatorError for invalid settings, key material, time or a provider failure.
     */
    verify(input: TimedVerification): TimeStepMatch | null
}

/**
 * Enroll, generate and check TOTP, mixed-v1 or letters-v1 with one immutable profile.
 * The common time policy is independent of the token alphabet. Each calculation accepts
 * the specific key and clock sample, so a reusable instance keeps no account data.
 *
 * @typeParam P The issuer profile retained in enrollment and import results.
 */
export class TimedCodes<P extends TimedProfile>
    extends AccountCredential<P>
    implements TimeBasedCodeVerifier
{
    /**
     * Bind the selected algorithm, width and interval before the first operation.
     * The client validates and copies external configuration at construction.
     *
     * @param profile Immutable configuration for one timed protocol.
     */
    constructor(profile: P) {
        super(profile)
    }

    /**
     * Calculate the token and interval together using one clock sample. The numeric
     * TOTP profile supplies its own period. Both text formats use 30-second intervals.
     *
     * @param input Key and trusted whole Unix second.
     * @returns A protected token, absolute step and interval with exclusive expiry.
     * @throws InvalidInputError if the request is missing or is not an object.
     * @throws InvalidTimeError for an invalid second or unrepresentable expiry.
     * @throws InvalidSecretError for an incompatible key.
     * @throws CodeGenerationError if the cryptography provider or text calculation fails.
     */
    generate(input: TimedInput): TimedCode {
        requireRequest(input)
        const { secret, unixSeconds } = input
        const { step, period } = interval(this.profile, secret, unixSeconds)
        const code = new SensitiveText(timedAt(this.profile, secret, step))

        return new TimedCode(code, step, period)
    }

    /**
     * Select the latest matching step unless an earlier matching step is already consumed.
     * The host must record a successful step atomically before granting access. Repeating
     * this call with identical input produces the same result, including after a match.
     *
     * @param input Credential, unmodified token, Unix seconds and optional bounds and history.
     * @returns The absolute matching step and signed offset, or null on rejection.
     * @throws InvalidInputError if the request is missing or is not an object.
     * @throws InvalidProfileError for an invalid drift window.
     * @throws InvalidTimeError for invalid seconds, prior step or interval overflow.
     * @throws InvalidSecretError if the key cannot be used with the selected settings.
     * @throws CodeGenerationError if a candidate cannot be computed.
     */
    verify(input: TimedVerification): TimeStepMatch | null {
        requireRequest(input)
        const { window, code, secret, unixSeconds, lastAcceptedStep } = input
        const current = interval(this.profile, secret, unixSeconds)
        const previous =
            lastAcceptedStep === null || lastAcceptedStep === undefined
                ? null
                : timePosition(lastAcceptedStep)

        if (window !== undefined && !isRequestObject(window)) {
            throw new InvalidProfileError('Expected a time step window.')
        }

        const range = timeWindow(current, window?.pastSteps, window?.futureSteps)
        const width = this.profile.kind === 'totp' ? this.profile.digits : this.profile.length
        const token = submittedToken(code, width)
        if (token === null) {
            return null
        }

        const matches = matchingPositions(range, token, (step) => timedAt(this.profile, secret, step))
        if (matches === null || (previous !== null && matches.first <= previous)) {
            return null
        }

        return Object.freeze({
            matchedStep: matches.last,
            offsetSteps: Number(matches.last - current.step),
        })
    }
}
