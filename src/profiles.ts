import { InvalidProfileError } from './errors.js'

/** Number of visible symbols on the device, including leading zeroes. */
export type CodeWidth = 6 | 7 | 8

/** Canonical algorithm names in enrollment links, independent of the Node implementation. */
export type HmacAlgorithm = 'SHA1' | 'SHA256' | 'SHA512'

/** Public TOTP settings supplied by an issuer and encoded in a standard setup link. */
export interface TotpSettings {
    readonly algorithm: HmacAlgorithm
    readonly digits: CodeWidth
    readonly periodSeconds: number
}

/** The iEX key restriction belongs to the application and cannot be inferred from a URI. */
export interface TotpProfile extends TotpSettings {
    readonly kind: 'totp'
    readonly requiresIexKey: boolean
}

/** RFC 4226 settings. A moving counter belongs to the caller, outside the profile. */
export interface HotpProfile {
    readonly kind: 'hotp'
    readonly digits: CodeWidth
}

/** Text protocols derive independent codes from their domain and length. */
export interface TextProfile<Kind extends 'mixed-v1' | 'letters-v1' = 'mixed-v1' | 'letters-v1'> {
    readonly kind: Kind
    readonly length: CodeWidth
}

/** A challenge version identifies its complete wire format and key length. */
export interface ChallengeProfile {
    readonly kind: 'ocra-qn08' | 'scan-v1'
}

/** A credential whose moving factor is time in whole Unix seconds. */
export type TimedProfile = TotpProfile | TextProfile
/** Discriminated public settings for all enrollment formats. */
export type CredentialProfile = TimedProfile | HotpProfile | ChallengeProfile

/** Validate widths even when an untyped JavaScript caller constructs a module. */
export function codeWidth(input: number): CodeWidth {
    if (input !== 6 && input !== 7 && input !== 8) {
        throw new InvalidProfileError('The output width must be 6, 7 or 8.')
    }
    return input
}

/** Return a supported name without accepting digest aliases from the OpenSSL backend. */
export function digestName(input: string): HmacAlgorithm {
    if (input !== 'SHA1' && input !== 'SHA256' && input !== 'SHA512') {
        throw new InvalidProfileError('Unsupported HMAC algorithm.')
    }
    return input
}

const iex = Object.freeze({
    kind: 'totp',
    algorithm: 'SHA256',
    digits: 8,
    periodSeconds: 30,
    requiresIexKey: true,
} as const)

/** Copy settings into an immutable profile. One unsigned 32-bit period is representable on the device. */
function createTotp(settings: TotpSettings, requiresIexKey: boolean): TotpProfile {
    if (!settings || typeof requiresIexKey !== 'boolean') {
        throw new InvalidProfileError('Invalid TOTP settings.')
    }
    const { algorithm, digits, periodSeconds } = settings
    if (!Number.isInteger(periodSeconds) || periodSeconds < 1 || periodSeconds > 4294967295) {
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

/** Factories for new iEX registrations, six-digit devices and explicit issuer settings. */
export const TotpProfile = Object.freeze({
    /** Select SHA-256, eight digits, a 30-second step and an exact 32-byte key. */
    iex(): TotpProfile {
        return iex
    },
    /** Select the standard SHA-1, six-digit, 30-second profile for an existing compatible device. */
    compatible(): TotpProfile {
        return createTotp({ algorithm: 'SHA1', digits: 6, periodSeconds: 30 }, false)
    },
    /** Validate an explicit issuer profile. This does not infer an iEX key policy. */
    custom(settings: TotpSettings): TotpProfile {
        return createTotp(settings, false)
    },
})

/** Validate caller-supplied structural types before capturing a module's configuration. */
export function copyTotp(profile: TotpProfile): TotpProfile {
    if (profile?.kind !== 'totp') {
        throw new InvalidProfileError('Expected a TOTP profile.')
    }
    if (profile === iex) {
        return iex
    }
    return createTotp(profile, profile.requiresIexKey)
}

/** Rebuild structural settings so later changes to the caller's object cannot affect an imported device. */
export function copyProfile(profile: CredentialProfile): CredentialProfile {
    switch (profile?.kind) {
        case 'totp':
            return copyTotp(profile)
        case 'hotp':
            return Object.freeze({ kind: 'hotp', digits: codeWidth(profile.digits) })
        case 'mixed-v1':
        case 'letters-v1':
            return Object.freeze({ kind: profile.kind, length: codeWidth(profile.length) })
        case 'ocra-qn08':
        case 'scan-v1':
            return Object.freeze({ kind: profile.kind })
        default:
            throw new InvalidProfileError('Expected a supported credential profile.')
    }
}

/** Compare only fields encoded on the wire. Apply the expected key policy separately. */
export function sameSettings(left: CredentialProfile, right: CredentialProfile): boolean {
    if (left.kind !== right.kind) {
        return false
    }
    if (left.kind === 'totp') {
        return (
            right.kind === 'totp' &&
            left.algorithm === right.algorithm &&
            left.digits === right.digits &&
            left.periodSeconds === right.periodSeconds
        )
    }
    if (left.kind === 'hotp') {
        return right.kind === 'hotp' && left.digits === right.digits
    }
    if ('length' in left) {
        return 'length' in right && left.length === right.length
    }
    return true
}
