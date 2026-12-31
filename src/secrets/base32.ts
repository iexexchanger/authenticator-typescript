import { InvalidSecretError } from '../errors.js'
import { maximumKeyBytes, requireKeySize } from './policy.js'

const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'
const maximumPaddedLength = Math.ceil(maximumKeyBytes / 5) * 8

/**
 * Represent decoded key material as canonical RFC 4648 text.
 *
 * Five-bit groups are read most significant bit first. Only the final
 * incomplete group is zero-filled. The result omits the optional padding.
 *
 * @param bytes Owned key bytes or the random bytes of one recovery code.
 * @returns Uppercase text for manual entry or inclusion in an enrollment.
 */
export function encodeBase32(bytes: Uint8Array): string {
    let text = ''
    let remaining = 0
    let bitCount = 0
    for (const octet of bytes) {
        remaining = (remaining << 8) | octet
        bitCount += 8
        while (bitCount >= 5) {
            bitCount -= 5
            text += alphabet.charAt(remaining >>> bitCount)
            remaining &= (1 << bitCount) - 1
        }
    }
    if (bitCount > 0) {
        text += alphabet.charAt(remaining << (5 - bitCount))
    }
    return text
}

/**
 * Determine the decoded length before allocating any key material.
 *
 * Each group of five octets occupies eight symbols including optional
 * padding. A supplied padding suffix must complete exactly one whole group.
 * Check the ASCII input first so Unicode case mapping cannot introduce aliases.
 *
 * @param text Caller-supplied manual key, with optional terminal equals signs.
 * @returns Uppercase data symbols and the exact allocation size.
 * @throws InvalidSecretError for unsupported characters, length or padding.
 */
function readEncoding(text: string): { symbols: string; size: number } {
    if (
        typeof text !== 'string' ||
        text.length > maximumPaddedLength ||
        !/^[A-Za-z2-7]+={0,6}$/.test(text)
    ) {
        throw new InvalidSecretError('Expected an RFC 4648 key with optional padding.')
    }
    const paddingStart = text.indexOf('=')
    const symbols = paddingStart === -1 ? text : text.slice(0, paddingStart)
    const size = Math.floor((symbols.length * 5) / 8)
    requireKeySize(size)

    if (symbols.length !== Math.ceil((size * 8) / 5)) {
        throw new InvalidSecretError('A Base32 key must encode complete octets.')
    }
    if (paddingStart !== -1 && text.length % 8 !== 0) {
        throw new InvalidSecretError('Incomplete Base32 padding.')
    }
    return { symbols: symbols.toUpperCase(), size }
}

/**
 * Decode one checked manual key into a temporary allocation.
 *
 * An incomplete final octet is discarded only when every unused bit is zero.
 * This guarantees a unique unpadded uppercase spelling for a given key.
 *
 * @param text Manual entry or the once-decoded secret field of an enrollment.
 * @returns Temporary bytes that the caller clears after taking ownership.
 * @throws InvalidSecretError for invalid spelling, size or nonzero trailing bits.
 */
export function decodeBase32(text: string): Uint8Array {
    const { symbols, size } = readEncoding(text)
    const bytes = new Uint8Array(size)
    let remaining = 0
    let bitCount = 0
    let offset = 0
    for (const symbol of symbols) {
        remaining = (remaining << 5) | alphabet.indexOf(symbol)
        bitCount += 5
        if (bitCount >= 8) {
            bitCount -= 8
            bytes[offset] = remaining >>> bitCount
            offset += 1
            remaining &= (1 << bitCount) - 1
        }
    }
    if (remaining !== 0) {
        bytes.fill(0)
        throw new InvalidSecretError('Nonzero unused bits in a Base32 key.')
    }
    return bytes
}
