import { CodeGenerationError } from '../../errors.js'
import type { CodeWidth, TextProfile } from '../../profiles.js'
import { SharedSecret } from '../../secrets/secret.js'

const domains = {
    'mixed-v1': Buffer.from('iex-otp-mixed-v1', 'ascii'),
    'letters-v1': Buffer.from('iex-otp-letters-v1', 'ascii'),
}
const mixedAlphabet = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789'
const maximumAttempts = 64

/**
 * Read five-bit groups from the most significant bit of the digest. A two-byte read
 * covers groups that straddle an octet boundary. The first 24 alphabet indices are
 * letters and the remaining eight are digits. A valid candidate must contain both.
 *
 * @param digest SHA-256 output for one width, step and attempt.
 * @param length Number of visible characters requested by the issuer.
 * @returns The complete mixed code or null when another digest is required.
 */
function mixedCandidate(digest: Buffer, length: CodeWidth): string | null {
    let candidate = ''
    let containsDigit = false
    let containsLetter = false

    for (let index = 0; index < length; index++) {
        const bitOffset = index * 5
        const pair = digest.readUInt16BE(Math.floor(bitOffset / 8))
        const shift = 11 - (bitOffset % 8)
        const symbol = (pair >>> shift) & 31
        candidate += mixedAlphabet.charAt(symbol)
        if (symbol < 24) {
            containsLetter = true
        } else {
            containsDigit = true
        }
    }

    return containsLetter && containsDigit ? candidate : null
}

/**
 * Map only the first 234 byte values to letters. That range contains nine complete
 * groups of 26, giving each letter the same number of possible input values.
 * A partial candidate is discarded when the digest runs out of admissible bytes.
 *
 * @param digest SHA-256 output for the current attempt.
 * @param length Number of uppercase ASCII letters to display.
 * @returns A complete code or null to request a fresh attempt.
 */
function letterCandidate(digest: Buffer, length: CodeWidth): string | null {
    let candidate = ''
    for (const byte of digest) {
        if (byte >= 234) {
            continue
        }

        candidate += String.fromCharCode(65 + (byte % 26))
        if (candidate.length === length) {
            return candidate
        }
    }

    return null
}

/**
 * Authenticate the domain, one-byte display width, eight-byte step and four-byte retry
 * index in that order. Both integers use network byte order. The width participates
 * in every attempt, which rules out generating a longer code and taking its prefix.
 *
 * @param profile Versioned text protocol selected by the issuer.
 * @param secret The validated 32-byte key assigned to the device.
 * @param step Whole 30-second interval number.
 * @returns The first admissible candidate in the protocol-defined sequence.
 * @throws CodeGenerationError if HMAC fails or no candidate is found in 64 attempts.
 */
export function textAt(profile: TextProfile, secret: SharedSecret, step: bigint): string {
    const domain = domains[profile.kind]
    const selectCandidate = profile.kind === 'mixed-v1' ? mixedCandidate : letterCandidate
    const message = Buffer.alloc(domain.length + 1 + 8 + 4)
    domain.copy(message)
    message.writeUInt8(profile.length, domain.length)
    message.writeBigUInt64BE(step, domain.length + 1)

    for (let attempt = 0; attempt < maximumAttempts; attempt++) {
        message.writeUInt32BE(attempt, message.length - 4)
        const digest = SharedSecret.hmac(secret, 'SHA256', message)
        const candidate = selectCandidate(digest, profile.length)
        if (candidate !== null) {
            return candidate
        }
    }

    throw new CodeGenerationError('The text candidate limit was reached.')
}
