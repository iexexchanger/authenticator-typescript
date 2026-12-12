import { timingSafeEqual } from 'node:crypto'
import { CodeGenerationError } from '../errors.js'
import type { HmacAlgorithm, CodeWidth, TimedProfile, TextProfile } from '../profiles.js'
import { SharedSecret } from '../secrets/secret.js'

/** Serialize a non-negative validated position in network byte order without losing its high bits. */
function movingFactor(position: bigint): Buffer {
    const bytes = Buffer.alloc(8)
    bytes.writeBigUInt64BE(position)
    return bytes
}

/** RFC 4226 dynamic truncation takes the offset from the last byte of the selected digest. */
export function numericCode(
    secret: SharedSecret,
    algorithm: HmacAlgorithm,
    message: Uint8Array,
    digits: CodeWidth,
): string {
    const digest = SharedSecret.hmac(secret, algorithm, message)
    const offset = digest.readUInt8(digest.length - 1) & 15
    const positive = digest.readUInt32BE(offset) & 0x7fffffff
    return String(positive % 10 ** digits).padStart(digits, '0')
}

/** Compare token bytes exactly. A submitted Unicode string may occupy more bytes than its JS length. */
export function matches(expected: string, submitted: string): boolean {
    if (typeof submitted !== 'string' || submitted.length !== expected.length) {
        return false
    }
    const actual = Buffer.from(submitted, 'utf8')
    if (actual.length !== expected.length) {
        return false
    }
    return timingSafeEqual(Buffer.from(expected, 'ascii'), actual)
}

/** HOTP uses the SHA-1 digest even when another module has selected a different TOTP profile. */
export function hotpAt(secret: SharedSecret, counter: bigint, digits: CodeWidth): string {
    return numericCode(secret, 'SHA1', movingFactor(counter), digits)
}

const textDomains = {
    'mixed-v1': Buffer.from('iex-otp-mixed-v1', 'ascii'),
    'letters-v1': Buffer.from('iex-otp-letters-v1', 'ascii'),
}

const mixedAlphabet = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789'

/** Consume consecutive five-bit groups from the most significant bit. Reject single-category candidates. */
function mixedCandidate(digest: Buffer, length: CodeWidth): string | null {
    let result = ''
    let containsDigit = false
    let containsLetter = false
    for (let index = 0; index < length; index++) {
        const bit = index * 5
        const pair = digest.readUInt16BE(Math.floor(bit / 8))
        const shift = 11 - (bit % 8)
        const symbol = (pair >>> shift) & 31
        result += mixedAlphabet.charAt(symbol)
        if (symbol < 24) {
            containsLetter = true
        } else {
            containsDigit = true
        }
    }
    if (!containsLetter || !containsDigit) {
        return null
    }
    return result
}

/** Only 234 byte values form complete groups of 26. Skip the remainder to avoid bias. */
function letterCandidate(digest: Buffer, length: CodeWidth): string | null {
    let result = ''
    for (const byte of digest) {
        if (byte >= 234) {
            continue
        }
        result += String.fromCharCode(65 + (byte % 26))
        if (result.length === length) {
            return result
        }
    }
    return null
}

/** The version, requested width, step and retry index all participate in the authenticated message. */
function textAt(profile: TextProfile, secret: SharedSecret, step: bigint): string {
    const domain = textDomains[profile.kind]
    const message = Buffer.alloc(domain.length + 1 + 8 + 4)
    domain.copy(message)
    message.writeUInt8(profile.length, domain.length)
    message.writeBigUInt64BE(step, domain.length + 1)
    for (let attempt = 0; attempt < 64; attempt++) {
        message.writeUInt32BE(attempt, message.length - 4)
        const digest = SharedSecret.hmac(secret, 'SHA256', message)
        const candidate =
            profile.kind === 'mixed-v1'
                ? mixedCandidate(digest, profile.length)
                : letterCandidate(digest, profile.length)
        if (candidate !== null) {
            return candidate
        }
    }
    throw new CodeGenerationError('The text candidate limit was reached.')
}

/** Resolve one step without consulting a clock or varying the caller's selected profile. */
export function timedAt(profile: TimedProfile, secret: SharedSecret, step: bigint): string {
    if (profile.kind === 'totp') {
        return numericCode(secret, profile.algorithm, movingFactor(step), profile.digits)
    }
    return textAt(profile, secret, step)
}
