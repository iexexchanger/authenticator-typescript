import { createHmac, randomBytes } from 'node:crypto'
import { isUint8Array } from 'node:util/types'
import { CodeGenerationError, InvalidSecretError, InvalidRecoveryCodeCountError } from '../errors.js'
import { Redacted, SensitiveText } from '../internal/sensitive.js'
import type { CredentialProfile, HmacAlgorithm } from '../profiles.js'
import { decodeBase32, encodeBase32, maximumKeyBytes } from './base32.js'

/** Request randomness only during issuance. Deterministic calculations never call this helper. */
export function freshBytes(size: number): Buffer {
    try {
        return randomBytes(size)
    } catch {
        throw new CodeGenerationError('The local random source is unavailable.')
    }
}

/** Key bytes are private, copied on input and never exposed as a shared mutable view. */
export class SharedSecret extends Redacted {
    readonly #bytes: Uint8Array

    /** Import decoded key material, bounded before allocation. */
    constructor(source: Uint8Array) {
        super()
        if (!isUint8Array(source) || source.byteLength < 16 || source.byteLength > maximumKeyBytes) {
            throw new InvalidSecretError('A shared key must contain 16 to 1024 bytes.')
        }
        // Copy just the visible range, including when a Buffer shares its backing store.
        this.#bytes = new Uint8Array(source)
        Object.freeze(this)
    }

    /**
     * Compute a single HMAC against the owned key without exposing an exported byte copy for
     * each candidate in a verification window. Each call creates an independent HMAC context.
     *
     * @internal Only the SDK's protocol implementations select a digest and encode the message.
     * @throws CodeGenerationError if the local cryptography provider rejects the calculation.
     */
    static hmac(secret: SharedSecret, algorithm: HmacAlgorithm, message: Uint8Array): Buffer {
        try {
            return createHmac(algorithm, secret.#bytes).update(message).digest()
        } catch {
            throw new CodeGenerationError('Local HMAC computation failed.')
        }
    }

    /** Number of raw key bytes, independent of the encoded text length. */
    get byteLength(): number {
        return this.#bytes.length
    }

    /** Return a fresh copy. Mutating the copy cannot change this credential. */
    revealBytes(): Uint8Array {
        return this.#bytes.slice()
    }

    /** Return the manual key as canonical uppercase Base32 without padding. */
    revealBase32(): string {
        return encodeBase32(this.#bytes)
    }
}

/** Import methods keep text encoding explicit at the application boundary. */
export const secrets = Object.freeze({
    /**
     * Copy raw bytes. Strings must be decoded explicitly by the application.
     *
     * @param source Decoded key material supplied by the application.
     * @returns An independent copy. Later changes to the input cannot change the key.
     * @throws InvalidSecretError if the input is outside 16–1,024 bytes.
     */
    fromBytes(source: Uint8Array): SharedSecret {
        return new SharedSecret(source)
    },

    /**
     * Check padding and unused bits before accepting an encoded key.
     *
     * @param encoded ASCII RFC 4648 text with canonical optional padding.
     * @returns A key whose manual representation is always uppercase and unpadded.
     * @throws InvalidSecretError for malformed text, ambiguous padding or invalid size.
     */
    fromBase32(encoded: string): SharedSecret {
        const bytes = decodeBase32(encoded)
        try {
            return new SharedSecret(bytes)
        } finally {
            bytes.fill(0)
        }
    },
})

/** Fresh TOTP keys follow the digest size. Fixed iEX formats and OCRA also enforce this on import. */
function issuanceSize(profile: CredentialProfile): number {
    if (profile.kind === 'hotp' || profile.kind === 'ocra-qn08') {
        return 20
    }
    if (profile.kind === 'totp') {
        if (profile.algorithm === 'SHA1') {
            return 20
        }
        if (profile.algorithm === 'SHA512') {
            return 64
        }
    }
    return 32
}

/** Apply the caller's trusted profile even when a URI advertises identical public settings. */
export function validateKey(secret: SharedSecret, profile: CredentialProfile): void {
    if (!(secret instanceof SharedSecret)) {
        throw new InvalidSecretError('Expected an imported shared secret.')
    }
    if (profile.kind === 'hotp' || (profile.kind === 'totp' && !profile.requiresIexKey)) {
        return
    }
    if (secret.byteLength !== issuanceSize(profile)) {
        throw new InvalidSecretError('Key length does not match the selected profile.')
    }
}

/** Issue fresh key bytes and clear the temporary allocation after the credential copies it. */
export function issueKey(profile: CredentialProfile): SharedSecret {
    const bytes = freshBytes(issuanceSize(profile))
    try {
        return new SharedSecret(bytes)
    } finally {
        bytes.fill(0)
    }
}

/** Generate one-time backup values. The host owns disclosure, storage, replacement and redemption. */
export const recoveryCodes = Object.freeze({
    /**
     * Issue 1–100 independent 128-bit codes, encoded as 26 uppercase Base32 characters each.
     *
     * @param count Size of the fresh batch. Omit to generate ten recovery values.
     * @returns Immutable collection of protected values. Display each only to its owner.
     * @throws InvalidRecoveryCodeCountError for a fractional or out-of-bounds count.
     * @throws CodeGenerationError when the local random source fails.
     */
    generate(count = 10): readonly SensitiveText[] {
        if (!Number.isInteger(count) || count < 1 || count > 100) {
            throw new InvalidRecoveryCodeCountError('A recovery batch requires 1 to 100 entries.')
        }
        const values: SensitiveText[] = []
        for (let index = 0; index < count; index++) {
            const raw = freshBytes(16)
            try {
                values.push(new SensitiveText(encodeBase32(raw)))
            } finally {
                raw.fill(0)
            }
        }
        return Object.freeze(values)
    },
})
