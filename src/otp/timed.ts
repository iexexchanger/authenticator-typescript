import { AccountCredential } from '../enrollment/credential.js'
import { InvalidProfileError, TimeOverflowError } from '../errors.js'
import { isRequestObject, requireRequest } from '../internal/input.js'
import { maximumPosition, timePosition, type Position } from '../internal/positions.js'
import { Redacted, SensitiveText } from '../internal/sensitive.js'
import type { TimedProfile } from '../profiles.js'
import { validateKey, type SharedSecret } from '../secrets/secret.js'
import { matches, timedAt } from './calculator.js'

/** Timed calculation input. Unix seconds are supplied by the trusted host and never sampled implicitly. */
export interface TimedInput {
    readonly secret: SharedSecret
    readonly unixSeconds: Position
}

/** Independently permit zero, one or two adjacent intervals in either direction. */
export interface TimeStepWindow {
    readonly pastSteps?: number
    readonly futureSteps?: number
}

/** A submitted string and the caller's optional replay history for one credential. */
export interface TimedVerification extends TimedInput {
    readonly code: string
    readonly window?: TimeStepWindow
    readonly lastAcceptedStep?: Position | null
}

/** Half-open validity interval in seconds. The code must be disclosed explicitly. */
export class TimedCode extends Redacted {
    readonly code: SensitiveText
    readonly timeStep: bigint
    readonly validFrom: bigint
    readonly expiresAt: bigint

    /** Keep time metadata and the code together while redacting the complete frame in diagnostics. */
    constructor(code: SensitiveText, timeStep: bigint, period: bigint) {
        super()
        this.code = code
        this.timeStep = timeStep
        this.validFrom = timeStep * period
        this.expiresAt = this.validFrom + period
        Object.freeze(this)
    }
}

/** The candidate the caller must consume atomically before granting access. */
export interface TimeStepMatch {
    readonly matchedStep: bigint
    readonly offsetSteps: number
}

/** Narrow contract for handlers that only verify time-based credentials. */
export interface TimeBasedCodeVerifier {
    /** Return an eligible match or null. The verifier never writes acceptance state. */
    verify(input: TimedVerification): TimeStepMatch | null
}

/** Compute the final usable step before adding a window offset or exclusive end. */
function interval(profile: TimedProfile, secret: SharedSecret, seconds: Position) {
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

/** Reject a fractional or unbounded search before calculating any candidates. */
function drift(value: number | undefined): bigint {
    if (value === undefined) {
        return 0n
    }
    if (!Number.isInteger(value) || value < 0 || value > 2) {
        throw new InvalidProfileError('Drift must be 0 to 2 whole steps.')
    }
    return BigInt(value)
}

/** Stateless verifier shared by numeric and text profiles. Every search evaluates its entire window. */
export class TimedCodes<P extends TimedProfile>
    extends AccountCredential<P>
    implements TimeBasedCodeVerifier
{
    /** Bind the immutable settings selected by the public factory. */
    constructor(profile: P) {
        super(profile)
    }

    /**
     * Generate a code and the exact half-open interval containing the supplied second.
     *
     * @param input Key and trusted whole Unix second. No clock is sampled.
     * @returns A protected token, absolute step and interval with exclusive expiry.
     * @throws InvalidInputError if the request is missing or is not an object.
     * @throws InvalidTimeError for an invalid second or unrepresentable expiry.
     * @throws InvalidSecretError for an incompatible key.
     */
    generate(input: TimedInput): TimedCode {
        requireRequest(input)
        const { secret, unixSeconds } = input
        const { step, period } = interval(this.profile, secret, unixSeconds)
        const code = new SensitiveText(timedAt(this.profile, secret, step))

        return new TimedCode(code, step, period)
    }

    /**
     * Select the latest matching step unless any match also hits consumed history.
     * A prior step of zero is meaningful. Atomically record a successful match in the host.
     *
     * @param input Credential, unmodified token, Unix seconds and optional bounds and history.
     * @returns The absolute matching step and signed offset, or null on rejection.
     * @throws InvalidInputError if the request is missing or is not an object.
     * @throws InvalidProfileError for an invalid drift window.
     * @throws InvalidTimeError for invalid seconds, prior step or interval overflow.
     * @throws InvalidSecretError if the key cannot be used with the selected settings.
     */
    verify(input: TimedVerification): TimeStepMatch | null {
        requireRequest(input)
        const { window, code, secret, unixSeconds, lastAcceptedStep } = input
        const { step, lastComplete } = interval(this.profile, secret, unixSeconds)
        let previous: bigint | null = null
        if (lastAcceptedStep !== null && lastAcceptedStep !== undefined) {
            previous = timePosition(lastAcceptedStep)
        }

        if (window !== undefined && !isRequestObject(window)) {
            throw new InvalidProfileError('Expected a time step window.')
        }
        const past = drift(window?.pastSteps)
        const future = drift(window?.futureSteps)
        const width = this.profile.kind === 'totp' ? this.profile.digits : this.profile.length
        if (typeof code !== 'string' || code.length !== width) {
            return null
        }

        const first = step < past ? 0n : step - past
        const last = step + future > lastComplete ? lastComplete : step + future
        let matchedStep: bigint | null = null
        let consumed = false
        for (let candidate = first; candidate <= last; candidate++) {
            const expected = timedAt(this.profile, secret, candidate)
            if (!matches(expected, code)) {
                continue
            }
            if (previous !== null && candidate <= previous) {
                consumed = true
            } else {
                matchedStep = candidate
            }
        }
        if (consumed || matchedStep === null) {
            return null
        }
        return Object.freeze({ matchedStep, offsetSteps: Number(matchedStep - step) })
    }
}
