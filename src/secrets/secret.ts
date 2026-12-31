import { createHmac, randomBytes } from 'node:crypto'
import { isUint8Array } from 'node:util/types'
import { CodeGenerationError, InvalidSecretError } from '../errors.js'
import { Redacted } from '../internal/sensitive.js'
import type { CredentialProfile, HmacAlgorithm } from '../profiles.js'
import { decodeBase32, encodeBase32 } from './base32.js'
import { keyPolicy, requireKeySize } from './policy.js'

/**
 * Obtain independent entropy only for explicit issuance operations.
 *
 * @internal
 * @param size Requested byte count selected by a protocol or recovery policy.
 * @returns A new temporary buffer whose lifetime belongs to the caller.
 * @throws CodeGenerationError if the local provider cannot supply randomness.
 */
export function freshBytes(size: number): Buffer {
    try {
        return randomBytes(size)
    } catch {
        throw new CodeGenerationError('The local random source is unavailable.')
    }
}

/**
 * Take ownership of exactly the visible part of a byte view.
 *
 * Node buffers can share a larger allocation. Reading the intrinsic length
 * avoids trusting instance properties on a caller-supplied typed array. The
 * allocation is bounded even if the caller uses a growable backing store.
 *
 * @param source Bytes supplied by a caller or an internal decoder.
 * @returns A private copy whose backing store has exactly the required size.
 * @throws InvalidSecretError for a wrong view type, invalid size or failed copy.
 */
function copyKey(source: Uint8Array): Uint8Array {
    if (!isUint8Array(source)) {
        throw new InvalidSecretError('Expected key material in a Uint8Array.')
    }
    const size = Reflect.get(Uint8Array.prototype, 'byteLength', source)
    requireKeySize(size)
    const owned = new Uint8Array(size)
    try {
        owned.set(source)
    } catch {
        owned.fill(0)
        throw new InvalidSecretError('The supplied key view is unavailable.')
    }
    return owned
}

/**
 * Hold a credential in a private immutable wrapper for repeated local use.
 *
 * The byte view never escapes. Explicit exports return independent data
 * and are subject to the application's storage and disclosure policies.
 */
export class SharedSecret extends Redacted {
    readonly #bytes: Uint8Array

    /**
     * Capture decoded bytes and freeze the visible credential object.
     *
     * @param source A validated representation of 16 through 1,024 bytes.
     * @throws InvalidSecretError if the material cannot be imported.
     */
    constructor(source: Uint8Array) {
        super()
        this.#bytes = copyKey(source)
        Object.freeze(this)
    }

    /**
     * Compute one protocol digest directly against the owned key.
     *
     * Each candidate receives an independent Node HMAC context. The operation
     * needs no separate copy of the secret for each position in a window.
     *
     * @internal
     * @param secret Imported key validated against the selected profile.
     * @param algorithm Digest name fixed by that profile.
     * @param message Exact protocol bytes, including byte order and domain.
     * @returns A fresh digest for truncation by the calling calculator.
     * @throws CodeGenerationError if the local provider rejects the operation.
     */
    static hmac(secret: SharedSecret, algorithm: HmacAlgorithm, message: Uint8Array): Buffer {
        try {
            const context = createHmac(algorithm, secret.#bytes)
            context.update(message)
            return context.digest()
        } catch {
            throw new CodeGenerationError('Local HMAC computation failed.')
        }
    }

    /**
     * Read the decoded key size without producing a copy of the material.
     *
     * @returns The exact byte length used by the HMAC provider.
     */
    get byteLength(): number {
        return this.#bytes.byteLength
    }

    /**
     * Export binary material for a protected application-owned store.
     *
     * @returns A detached copy whose mutation cannot change future calculations.
     */
    revealBytes(): Uint8Array {
        return this.#bytes.slice()
    }

    /**
     * Export the manual setup key for a trusted display or URI builder.
     *
     * @returns The complete uppercase key without padding. Keep it out of logs.
     */
    revealBase32(): string {
        return encodeBase32(this.#bytes)
    }
}

/**
 * Limit the lifetime of buffers created by the SDK itself.
 *
 * @param bytes A decoder or random source allocation, never caller-owned input.
 * @returns The credential after its temporary material has been cleared.
 * @throws InvalidSecretError when admission of the temporary bytes fails.
 */
function consumeTemporary(bytes: Uint8Array): SharedSecret {
    try {
        return new SharedSecret(bytes)
    } finally {
        bytes.fill(0)
    }
}

/**
 * Apply the stored profile on every import and calculation.
 *
 * @param secret Credential returned by a public key reader or issuance operation.
 * @param profile Trusted settings independent of any submitted response.
 * @throws InvalidSecretError for an unknown credential or incompatible key length.
 */
export function validateKey(secret: SharedSecret, profile: CredentialProfile): void {
    if (!(secret instanceof SharedSecret)) {
        throw new InvalidSecretError('Expected an imported shared secret.')
    }
    const policy = keyPolicy(profile)
    if (policy.exactOnImport && secret.byteLength !== policy.issueBytes) {
        throw new InvalidSecretError('Key length does not match the selected profile.')
    }
}

/**
 * Issue a single independent credential for the selected module.
 *
 * @param profile Settings chosen for the new registration.
 * @returns A fresh secret ready for storage or assignment to one enrollment.
 * @throws CodeGenerationError when the random source is unavailable.
 */
export function issueKey(profile: CredentialProfile): SharedSecret {
    const policy = keyPolicy(profile)
    return consumeTemporary(freshBytes(policy.issueBytes))
}

/**
 * Import stored credentials through explicit binary and text boundaries.
 *
 * These operations enforce general size and representation constraints.
 * Each credential resource separately enforces its trusted key policy.
 */
export const secrets = Object.freeze({
    /**
     * Restore a binary key from its exact visible byte range.
     *
     * @param source Decoded bytes, including Buffer slices from a protected store.
     * @returns An independent credential. The caller retains its original bytes.
     * @throws InvalidSecretError for unexpected input or a key outside 16–1,024 bytes.
     */
    fromBytes(source: Uint8Array): SharedSecret {
        return new SharedSecret(source)
    },

    /**
     * Restore a manual key with strict RFC 4648 padding and trailing-bit checks.
     *
     * @param encoded ASCII Base32 text with optional canonical padding.
     * @returns A credential with the same binary representation as a raw import.
     * @throws InvalidSecretError for malformed text or an unsupported key size.
     */
    fromBase32(encoded: string): SharedSecret {
        return consumeTemporary(decodeBase32(encoded))
    },
})
