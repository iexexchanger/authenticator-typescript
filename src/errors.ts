/**
 * Base class for configuration, protocol and local provider failures.
 *
 * Ordinary verification mismatches use the return type of each resource.
 * A thrown error signals that the requested operation could not be completed.
 */
export class AuthenticatorError extends Error {
    /**
     * Identify the failing rule without attaching the submitted value or a provider cause.
     *
     * @param message Static explanation suitable for local diagnostics.
     */
    constructor(message: string) {
        super(message)
        this.name = new.target.name
    }
}

/**
 * The method requires named inputs and received a missing or malformed request.
 * Check the caller's request construction before retrying a verification.
 */
export class InvalidInputError extends AuthenticatorError {}

/**
 * The requested algorithm, output width, interval or search window is unsupported.
 * Compare the supplied settings with the trusted enrollment record.
 */
export class InvalidProfileError extends AuthenticatorError {}

/**
 * A key failed its encoding, general size or profile-specific admission rule.
 * Import bytes and Base32 text through their respective secret readers.
 */
export class InvalidSecretError extends AuthenticatorError {}

/**
 * A registration violated its wire schema, identity rules or expected profile.
 * A batch raising this error has no usable partial import result.
 */
export class InvalidEnrollmentError extends AuthenticatorError {}

/**
 * A trusted second or previously accepted step lies outside the supported integer range.
 * Pass exact Unix seconds and preserve larger values as bigint.
 */
export class InvalidTimeError extends AuthenticatorError {}

/**
 * The submitted second is representable but the active interval cannot end in range.
 * A verifier cannot promise a valid expiry for this position.
 */
export class TimeOverflowError extends InvalidTimeError {}

/**
 * A counter cannot be represented exactly in the supported position range.
 * Keep counter state as an integer without any floating-point conversions.
 */
export class InvalidCounterError extends AuthenticatorError {}

/**
 * This position is usable for calculation only because no successor fits.
 * Replace the credential before attempting another counter-based acceptance.
 */
export class CounterExhaustedError extends InvalidCounterError {}

/**
 * A local provider failed to obtain randomness or compute a response.
 * Keep the operation pending until a complete calculation succeeds.
 */
export class CodeGenerationError extends AuthenticatorError {}

/**
 * The requested Scan context or action cannot be expressed by the protocol.
 * Correct the issuer's operation data before presenting it for approval.
 */
export class InvalidChallengeError extends AuthenticatorError {}

/**
 * A recovery batch must contain a whole number of entries from one through 100.
 * No random values are issued until this limit is satisfied.
 */
export class InvalidRecoveryCodeCountError extends AuthenticatorError {}

/**
 * A local renderer could not accept or encode the requested payload.
 * The SDK discards the underlying provider's message to protect its input.
 */
export class QrRenderingError extends AuthenticatorError {}

/**
 * The built-in PNG renderer was selected without its optional image backend.
 * Install the supported peer or configure a trusted local renderer.
 */
export class QrRendererUnavailableError extends QrRenderingError {}

/**
 * The original UTF-8 payload exceeds one supported symbol at correction level M.
 * Shorten the source enrollment fields before issuing replacement setup data.
 */
export class QrCapacityExceededError extends QrRenderingError {}
