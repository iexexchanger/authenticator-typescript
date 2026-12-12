import { InvalidSecretError } from '../errors.js'

const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'
export const maximumKeyBytes = 1024
const maximumEncodedLength = Math.ceil(maximumKeyBytes / 5) * 8

/** Encode RFC 4648 Base32 without padding. At most twelve pending bits fit in the accumulator. */
export function encodeBase32(bytes: Uint8Array): string {
    let result = ''
    let pending = 0
    let bits = 0
    for (const byte of bytes) {
        pending = (pending << 8) | byte
        bits += 8
        while (bits >= 5) {
            bits -= 5
            result += alphabet.charAt((pending >>> bits) & 31)
        }
    }
    if (bits > 0) {
        result += alphabet.charAt((pending << (5 - bits)) & 31)
    }
    return result
}

/** Accept lowercase and canonical optional padding. Reject ambiguous lengths and nonzero unused bits. */
export function decodeBase32(input: string): Buffer {
    if (
        typeof input !== 'string' ||
        input.length === 0 ||
        input.length > maximumEncodedLength ||
        !/^[A-Za-z2-7]+={0,6}$/.test(input)
    ) {
        throw new InvalidSecretError('Invalid Base32 text or size.')
    }
    const normalized = input.toUpperCase()
    const digits = normalized.replace(/=+$/, '')
    const size = Math.floor((digits.length * 5) / 8)
    const canonicalDigits = Math.ceil((size * 8) / 5)
    const paddedLength = Math.ceil(size / 5) * 8
    if (
        digits.length !== canonicalDigits ||
        (digits.length !== normalized.length && normalized.length !== paddedLength)
    ) {
        throw new InvalidSecretError('Invalid Base32 length or padding.')
    }
    const output = Buffer.alloc(size)
    let bits = 0
    let pending = 0
    let offset = 0
    for (const digit of digits) {
        pending = (pending << 5) | alphabet.indexOf(digit)
        bits += 5
        if (bits >= 8) {
            bits -= 8
            output[offset++] = (pending >>> bits) & 255
        }
    }
    if ((pending & ((1 << bits) - 1)) !== 0) {
        output.fill(0)
        throw new InvalidSecretError('Non-canonical Base32 trailing bits.')
    }
    return output
}
