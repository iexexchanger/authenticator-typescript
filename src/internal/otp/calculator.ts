import type { CodeWidth, HmacAlgorithm, TimedProfile } from '../../profiles.js'
import { SharedSecret } from '../../secrets/secret.js'
import { textAt } from './text.js'

/**
 * Encode one validated HOTP counter or TOTP step as the eight bytes required by RFC 4226.
 * Big-endian serialization accepts bigint directly, preserving positions above 2^53.
 *
 * @param position Non-negative moving factor already checked by the calling resource.
 * @returns An independent buffer that can be passed directly to the HMAC provider.
 */
function movingFactor(position: bigint): Buffer {
    const bytes = Buffer.alloc(8)
    bytes.writeBigUInt64BE(position)
    return bytes
}

/**
 * Apply RFC 4226 dynamic truncation to an already encoded protocol message.
 * The low nibble of the final digest byte selects the four-byte window for all supported
 * digests. Clearing the sign bit leaves the 31-bit value used for decimal reduction.
 *
 * @param secret Validated credential for the selected protocol.
 * @param algorithm Digest fixed by the issuer or challenge suite.
 * @param message Exact moving factor or challenge bytes, including any protocol prefix.
 * @param digits Fixed display width, including significant leading zeroes.
 * @returns An ASCII token with the requested width.
 * @throws CodeGenerationError if the local HMAC provider fails.
 */
export function numericCode(
    secret: SharedSecret,
    algorithm: HmacAlgorithm,
    message: Uint8Array,
    digits: CodeWidth,
): string {
    const digest = SharedSecret.hmac(secret, algorithm, message)
    const offset = digest.readUInt8(digest.length - 1) & 0x0f
    const truncated = digest.readUInt32BE(offset) & 0x7fffffff
    const decimal = truncated % 10 ** digits

    return String(decimal).padStart(digits, '0')
}

/**
 * Compute the RFC 4226 token for one event without reserving a subsequent event.
 * Verification can invoke this for several candidates, always using the same key and width.
 *
 * @param secret Key enrolled for the counter-based device.
 * @param counter Exact event position. Generation can use the final representable value.
 * @param digits Decimal width selected when the credential was issued.
 * @returns The zero-padded SHA-1 token for this position.
 * @throws CodeGenerationError if the local HMAC provider fails.
 */
export function hotpAt(secret: SharedSecret, counter: bigint, digits: CodeWidth): string {
    return numericCode(secret, 'SHA1', movingFactor(counter), digits)
}

/**
 * Dispatch by the profile captured at client construction. A time step has already been
 * derived from one clock sample, so a multi-step search cannot cross a clock boundary.
 *
 * @param profile Immutable issuer settings with a known numeric or text protocol.
 * @param secret Key checked against this profile before the calculation.
 * @param step Absolute step number, independent of any search offset.
 * @returns The full fixed-width token in its original case.
 * @throws CodeGenerationError if HMAC fails or a text protocol exhausts its candidate limit.
 */
export function timedAt(profile: TimedProfile, secret: SharedSecret, step: bigint): string {
    if (profile.kind === 'totp') {
        return numericCode(secret, profile.algorithm, movingFactor(step), profile.digits)
    }

    return textAt(profile, secret, step)
}
