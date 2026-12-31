import { InvalidSecretError } from '../errors.js'
import type { CredentialProfile } from '../profiles.js'

export const minimumKeyBytes = 16
export const maximumKeyBytes = 1024

/**
 * Enforce a byte budget shared by text decoding and binary import.
 *
 * @param size Exact number of decoded key bytes, independent of padding.
 * @throws InvalidSecretError if the size is outside the supported interval.
 */
export function requireKeySize(size: number): void {
    if (size < minimumKeyBytes || size > maximumKeyBytes) {
        throw new InvalidSecretError('A shared key must contain 16 to 1024 bytes.')
    }
}

/**
 * Keep issuance length and restoration constraints together for each protocol.
 *
 * Standard OTP accepts valid existing keys across the general size range.
 * The selected digest determines the length generated for new registrations.
 * The iEX preset and versioned protocols also enforce that length on import.
 */
interface KeyPolicy {
    readonly issueBytes: number
    readonly exactOnImport: boolean
}

const digestBytes = { SHA1: 20, SHA256: 32, SHA512: 64 }

/**
 * Resolve key policy from the trusted profile held by a credential resource.
 *
 * @param profile Validated immutable settings, including the TOTP key policy.
 * @returns The issuance size in bytes and whether imported sizes must match.
 */
export function keyPolicy(profile: CredentialProfile): KeyPolicy {
    switch (profile.kind) {
        case 'totp':
            return { issueBytes: digestBytes[profile.algorithm], exactOnImport: profile.requiresIexKey }
        case 'hotp':
            return { issueBytes: 20, exactOnImport: false }
        case 'ocra-qn08':
            return { issueBytes: 20, exactOnImport: true }
        case 'mixed-v1':
        case 'letters-v1':
        case 'scan-v1':
            return { issueBytes: 32, exactOnImport: true }
    }
}
