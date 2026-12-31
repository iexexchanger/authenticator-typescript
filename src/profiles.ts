import { InvalidProfileError } from './errors.js'

/**
 * Select the total number of visible symbols, including leading zeroes.
 * Numeric protocols count decimal digits. The two text protocols count ASCII symbols.
 */
export type CodeWidth = 6 | 7 | 8

/**
 * Retain the canonical digest names used in standard provisioning links.
 * An issuer's choice controls both the TOTP calculation and the size of newly issued keys.
 */
export type HmacAlgorithm = 'SHA1' | 'SHA256' | 'SHA512'

/**
 * Describe the three TOTP parameters carried on the wire. Obtain these from the
 * issuing service for an existing device. A submitted code cannot identify them.
 */
export interface TotpSettings {
    readonly algorithm: HmacAlgorithm
    readonly digits: CodeWidth
    readonly periodSeconds: number
}

/**
 * Combine wire settings with the service's key policy. The strict iEX preset
 * requires exactly 32 bytes. A generic setup URI carrying the same digest,
 * width and period cannot communicate that additional restriction.
 */
export interface TotpProfile extends TotpSettings {
    readonly kind: 'totp'
    readonly requiresIexKey: boolean
}

/**
 * Select the decimal width for an RFC 4226 credential. The digest is fixed to
 * SHA-1. The event position belongs to each device and lives outside the profile.
 */
export interface HotpProfile {
    readonly kind: 'hotp'
    readonly digits: CodeWidth
}

/**
 * Identify a text alphabet and its authenticated display length. Both protocols
 * use 30-second intervals, but their HMAC domains and character selection differ.
 *
 * @typeParam Kind Preserve the exact protocol in typed enrollment results.
 */
export interface TextProfile<Kind extends 'mixed-v1' | 'letters-v1' = 'mixed-v1' | 'letters-v1'> {
    readonly kind: Kind
    readonly length: CodeWidth
}

/**
 * Bind challenge enrollment to one suite and its prescribed key length.
 * Questions, operation bytes and deadlines belong to individual verification requests.
 */
export interface ChallengeProfile {
    readonly kind: 'ocra-qn08' | 'scan-v1'
}

/**
 * Group credentials whose moving factor is derived from Unix seconds. All three
 * variants support the same window and replay checks while retaining their own encoders.
 */
export type TimedProfile = TotpProfile | TextProfile

/**
 * Capture the complete set of settings needed to select an enrolled device's resource.
 * Store the chosen profile with the credential so later changes to client defaults
 * cannot alter how already deployed devices are verified.
 */
export type CredentialProfile = TimedProfile | HotpProfile | ChallengeProfile

/**
 * Enforce the device's supported widths at the JavaScript boundary. Numeric strings
 * and fractional values must be rejected before any output is generated.
 *
 * @param input Width from a configuration object or a decoded setup field.
 * @returns A supported literal width suitable for typed profile construction.
 * @throws InvalidProfileError unless the width is exactly six, seven or eight.
 */
export function codeWidth(input: number): CodeWidth {
    if (input !== 6 && input !== 7 && input !== 8) {
        throw new InvalidProfileError('The output width must be 6, 7 or 8.')
    }

    return input
}

/**
 * Restrict new profiles to digest identifiers defined by the enrollment protocol.
 * Backend-specific aliases would make canonical setup links depend on the local runtime.
 *
 * @param input Digest name from issuer settings or a decoded setup field.
 * @returns The supported canonical algorithm identifier.
 * @throws InvalidProfileError for an unknown or noncanonical name.
 */
export function digestName(input: string): HmacAlgorithm {
    if (input !== 'SHA1' && input !== 'SHA256' && input !== 'SHA512') {
        throw new InvalidProfileError('Unsupported HMAC algorithm.')
    }

    return input
}

const iex: TotpProfile = Object.freeze({
    kind: 'totp',
    algorithm: 'SHA256',
    digits: 8,
    periodSeconds: 30,
    requiresIexKey: true,
})

/**
 * Copy only supported values. The mobile protocol represents the period as an
 * unsigned 32-bit integer, and division into steps requires a positive duration.
 * Enforce the strict key policy only together with the matching iEX wire settings.
 *
 * @param settings Validated or caller-supplied TOTP parameters to snapshot.
 * @param requiresIexKey Whether restoration must enforce a 32-byte key.
 * @returns A frozen profile independent of the caller's mutable object.
 * @throws InvalidProfileError for an unsupported setting or inconsistent key policy.
 */
function createTotp(settings: TotpSettings, requiresIexKey: boolean): TotpProfile {
    if (!settings || typeof requiresIexKey !== 'boolean') {
        throw new InvalidProfileError('Invalid TOTP settings.')
    }

    const { algorithm, digits, periodSeconds } = settings
    if (!Number.isInteger(periodSeconds) || periodSeconds < 1 || periodSeconds > 4_294_967_295) {
        throw new InvalidProfileError('The TOTP period must be between 1 and 4294967295 seconds.')
    }

    const profile: TotpProfile = {
        kind: 'totp',
        algorithm: digestName(algorithm),
        digits: codeWidth(digits),
        periodSeconds,
        requiresIexKey,
    }
    if (requiresIexKey && !sameSettings(profile, iex)) {
        throw new InvalidProfileError('The iEX key policy requires the iEX TOTP settings.')
    }

    return Object.freeze(profile)
}

/**
 * Build immutable TOTP settings for a known issuer. Defaults are appropriate for
 * new credentials only. Restore the saved policy for each existing registration.
 */
export const TotpProfile = Object.freeze({
    /**
     * Select the iEX preset used by a newly constructed client. A setup link can
     * express the numeric settings, while the host must remember the strict key policy.
     *
     * @returns SHA-256, eight digits, a 30-second step and exactly 32 key bytes.
     */
    iex(): TotpProfile {
        return iex
    },

    /**
     * Select the common six-digit profile when the service and device agreed on
     * SHA-1 and 30-second intervals. Existing compatible keys retain their original bytes.
     *
     * @returns Settings that issue 20-byte keys for new registrations.
     */
    compatible(): TotpProfile {
        return createTotp({ algorithm: 'SHA1', digits: 6, periodSeconds: 30 }, false)
    },

    /**
     * Validate explicit issuer parameters with the standard import policy.
     * Choosing the iEX wire settings here does not opt into its fixed key length.
     *
     * @param settings Algorithm, decimal width and whole seconds per interval.
     * @returns A frozen copy that can be passed to the client or saved with the credential.
     * @throws InvalidProfileError if one of the requested settings is unsupported.
     */
    custom(settings: TotpSettings): TotpProfile {
        return createTotp(settings, false)
    },
})

/**
 * Enforce the TOTP-only default in client configuration. JavaScript callers can pass
 * a structurally different type even when TypeScript restricts the property.
 *
 * @param profile Issuer settings supplied as the client's TOTP default.
 * @returns A validated TOTP snapshot with the original key policy.
 * @throws InvalidProfileError for a different protocol or inconsistent settings.
 */
export function copyTotp(profile: TotpProfile): TotpProfile {
    const snapshot = copyProfile(profile)
    if (snapshot.kind !== 'totp') {
        throw new InvalidProfileError('Expected a TOTP profile.')
    }

    return snapshot
}

/**
 * Capture the protocol identifier exactly once and copy only its declared settings.
 * This keeps accessor-backed configuration consistent and prevents later mutations
 * of the input object from changing the selected calculation or import policy.
 *
 * @param profile Trusted issuer record supplied by the host application.
 * @returns A validated, immutable profile for one supported protocol.
 * @throws InvalidProfileError for an unknown discriminator or invalid settings.
 */
export function copyProfile(profile: CredentialProfile): CredentialProfile {
    const kind = profile?.kind
    switch (kind) {
        case 'totp':
            return profile === iex ? iex : createTotp(profile, profile.requiresIexKey)
        case 'hotp':
            return Object.freeze({ kind, digits: codeWidth(profile.digits) })
        case 'mixed-v1':
        case 'letters-v1':
            return Object.freeze({ kind, length: codeWidth(profile.length) })
        case 'ocra-qn08':
        case 'scan-v1':
            return Object.freeze({ kind })
        default:
            throw new InvalidProfileError('Expected a supported credential profile.')
    }
}

/**
 * Compare only the protocol settings that can be represented in a setup link.
 * Import separately checks the key against the trusted service policy. User labels
 * and service identifiers require their own application-level identity checks.
 *
 * @param left Settings derived from a registration or a newly built profile.
 * @param right Settings required by the issuer.
 * @returns True when both sides select the same public protocol parameters.
 */
export function sameSettings(left: CredentialProfile, right: CredentialProfile): boolean {
    switch (left.kind) {
        case 'totp':
            return (
                right.kind === 'totp' &&
                left.algorithm === right.algorithm &&
                left.digits === right.digits &&
                left.periodSeconds === right.periodSeconds
            )
        case 'hotp':
            return right.kind === 'hotp' && left.digits === right.digits
        case 'mixed-v1':
        case 'letters-v1':
            return right.kind === left.kind && left.length === right.length
        case 'ocra-qn08':
        case 'scan-v1':
            return right.kind === left.kind
    }
}
