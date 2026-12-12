/** Base for operational SDK failures. Messages identify the failed rule without echoing caller data. */
export class AuthenticatorError extends Error {
    /** Retain a distinct error name for logging and support instanceof-based recovery. */
    constructor(message: string) {
        super(message)
        this.name = new.target.name
    }
}

/** A JavaScript caller supplied a missing or malformed request instead of an input object. */
export class InvalidInputError extends AuthenticatorError {}
/** A module setting, output width or verification window is unsupported. */
export class InvalidProfileError extends AuthenticatorError {}
/** Key bytes, Base32 spelling or a profile's key length policy did not match. */
export class InvalidSecretError extends AuthenticatorError {}
/** A registration field, URI, profile binding or batch identity was invalid. */
export class InvalidEnrollmentError extends AuthenticatorError {}
/** An absolute second or a previously accepted step is outside the integer domain. */
export class InvalidTimeError extends AuthenticatorError {}
/** The current interval would have an unrepresentable exclusive end. */
export class TimeOverflowError extends InvalidTimeError {}
/** The caller supplied a negative, rounded or out-of-range position. */
export class InvalidCounterError extends AuthenticatorError {}
/** A legal HOTP generation position has no representable successor for acceptance. */
export class CounterExhaustedError extends InvalidCounterError {}
/** The local cryptography backend could not issue random bytes or calculate a code. */
export class CodeGenerationError extends AuthenticatorError {}
/** A Scan request cannot be issued for the specified context or operation. */
export class InvalidChallengeError extends AuthenticatorError {}
/** The requested number of recovery credentials is outside the batch contract. */
export class InvalidRecoveryCodeCountError extends AuthenticatorError {}
/** A local PNG could not be produced. The original payload is omitted. */
export class QrRenderingError extends AuthenticatorError {}
/** No local image encoder is installed for the default renderer. */
export class QrRendererUnavailableError extends QrRenderingError {}
/** The payload cannot fit in one QR code with error correction level M. */
export class QrCapacityExceededError extends QrRenderingError {}
