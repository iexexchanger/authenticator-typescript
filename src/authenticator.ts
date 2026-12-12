import { Ocra } from './challenges/ocra.js'
import { Scan } from './challenges/scan.js'
import { enrollmentUris } from './enrollment/parser.js'
import { QrRenderingError } from './errors.js'
import { Hotp } from './otp/hotp.js'
import { TimedCodes } from './otp/timed.js'
import { codeWidth, copyTotp, TotpProfile, type CodeWidth, type TextProfile } from './profiles.js'
import { localRenderer, type QrCodeRenderer } from './qr/renderer.js'
import { recoveryCodes, secrets } from './secrets/secret.js'

/**
 * Single entry point for offline enrollment and verification. Modules capture immutable settings only.
 * The host owns trusted time, key storage, replay state and authorization decisions.
 */
export const Authenticator = Object.freeze({
    /**
     * Use the iEX preset for new credentials. Pass the stored profile for existing devices.
     *
     * The default uses SHA-256, eight digits, 30 seconds and a 32-byte key.
     *
     * @param profile Preset or issuer settings selected through TotpProfile.custom.
     * @returns A reusable module that never retains keys or acceptance history.
     * @throws InvalidProfileError if the selected settings or key policy are inconsistent.
     */
    totp(profile: TotpProfile = TotpProfile.iex()): TimedCodes<TotpProfile> {
        return new TimedCodes(copyTotp(profile))
    },

    /**
     * Create an RFC 4226 verifier. The caller supplies the expected counter for every attempt.
     *
     * @param digits Fixed width including leading zeroes. Defaults to six.
     * @returns A module reporting both the matching position and its exact successor.
     * @throws InvalidProfileError if the width is outside the supported range.
     */
    hotp(digits: CodeWidth = 6): Hotp {
        return new Hotp(digits)
    },

    /**
     * Configure mixed-v1 using the exact enrolled width, including both letters and digits.
     *
     * @param length Display width, authenticated as part of every calculation.
     * @returns A 30-second verifier for mixed codes with a fixed 32-byte key.
     * @throws InvalidProfileError unless the length is six, seven or eight.
     */
    mixedCodes(length: CodeWidth = 8): TimedCodes<TextProfile<'mixed-v1'>> {
        return new TimedCodes({ kind: 'mixed-v1', length: codeWidth(length) })
    },

    /**
     * Select the uppercase letters-v1 protocol with its own HMAC domain.
     *
     * @param length Number of ASCII letters displayed by the enrolled device.
     * @returns A 30-second verifier that compares exact, case-sensitive text.
     * @throws InvalidProfileError unless the length is six, seven or eight.
     */
    letterCodes(length: CodeWidth = 8): TimedCodes<TextProfile<'letters-v1'>> {
        return new TimedCodes({ kind: 'letters-v1', length: codeWidth(length) })
    },

    /**
     * Verify an answer to a caller-owned eight-digit OCRA question.
     *
     * @returns A module for OCRA-1:HOTP-SHA1-6:QN08. The caller keeps the original
     * question, enforces its lifetime and atomically consumes a successful answer.
     */
    ocra(): Ocra {
        return new Ocra()
    },

    /**
     * Issue and compare operation-bound Scan challenges with a caller-supplied deadline.
     *
     * @returns A module supporting five operation types. Preserve the payload and
     * bind it to the intended user before displaying the challenge.
     */
    scan(): Scan {
        return new Scan()
    },

    /**
     * Import a key with an explicit byte or Base32 representation.
     *
     * @returns An importer for Uint8Array values and canonical manual keys.
     * Use the selected module's generateSecret method for issuance.
     */
    secrets(): typeof secrets {
        return secrets
    },

    /**
     * Inspect unclassified registration links or validate an entire batch before accepting any entry.
     *
     * @returns A parser for otpauth and iexauth links. Authenticate the issuer
     * independently before trusting a user-supplied registration.
     */
    enrollmentUris(): typeof enrollmentUris {
        return enrollmentUris
    },

    /**
     * Issue a bounded collection of independently generated backup values.
     *
     * @returns A generator that allows explicit disclosure of each value. The caller
     * manages storage, one-time redemption and invalidation of previous batches.
     */
    recoveryCodes(): typeof recoveryCodes {
        return recoveryCodes
    },

    /**
     * Use a trusted custom renderer for this call or lazily load the local PNG backend.
     *
     * @param renderer Local implementation permitted to see the complete payload.
     * @returns The supplied renderer or the built-in PNG encoder. The selection is
     * local to this call and has no effect on a subsequent request.
     * @throws QrRenderingError when a custom renderer has no callable renderPng method.
     */
    qr(renderer: QrCodeRenderer = localRenderer): QrCodeRenderer {
        if (typeof renderer?.renderPng !== 'function') {
            throw new QrRenderingError('Expected a QR renderer with a renderPng method.')
        }
        return renderer
    },
})
