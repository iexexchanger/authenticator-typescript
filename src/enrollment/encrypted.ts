import { CodeGenerationError, InvalidEnrollmentError } from '../errors.js'
import { maximumPosition, position, type Position } from '../internal/positions.js'
import { Redacted } from '../internal/sensitive.js'
import { maximumPayloadBytes } from '../qr/capacity.js'
import { freshBytes } from '../secrets/secret.js'
import { Enrollment, EnrollmentUri } from './registration.js'

const lifetimeSeconds = 300n
const keyBytes = 32
const nonceBytes = 24
const tagBytes = 16

/**
 * A pending device registration protected for delivery over two independent channels.
 *
 * Give the local renderer only the QR payload. A recipient holding the image and
 * the unlock key can recover the original URI offline. The issuer must still
 * enforce the deadline and consume the first successful confirmation atomically.
 */
export class EncryptedEnrollment extends Redacted {
    readonly qr: EnrollmentUri
    readonly expiresAt: bigint
    readonly #key: string

    /**
     * Keep the result immutable and the key outside ordinary property enumeration.
     * Only the issuing operation creates this result, after validating the frame size.
     *
     * @param frame Complete ASCII IEXSETUP1 payload for an iEX Authenticator device.
     * @param expiresAt First Unix second at which confirmation must be refused.
     * @param key Separate unpadded Base64url representation of the temporary key.
     */
    constructor(frame: string, expiresAt: bigint, key: string) {
        super()
        this.qr = new EnrollmentUri(frame)
        this.expiresAt = expiresAt
        this.#key = key
        Object.freeze(this)
    }

    /**
     * Disclose the exact key for delivery to the intended user through a separate channel.
     * Keep the returned string out of URLs, telemetry and all QR rendering requests.
     *
     * @returns A case-sensitive, 43-character Base64url key without padding.
     */
    unlockKey(): string {
        return this.#key
    }
}

/**
 * Seal the original canonical setup link without issuing another credential.
 *
 * The reader authenticates the entire ASCII header, including its final colon.
 * The encoded body contains the nonce followed by ciphertext and the attached
 * authentication tag. Each issuance uses fresh material, including repeat calls
 * for the same pending registration and timestamp.
 *
 * @param enrollment Validated pending enrollment whose key the issuer retains.
 * @param unixSeconds Trusted positive issue time in whole Unix seconds.
 * @returns A protected QR payload, a separate unlock key and an exclusive deadline.
 * @throws InvalidEnrollmentError for an invalid registration, time or QR size.
 * @throws CodeGenerationError if the optional cipher or secure randomness is unavailable.
 */
export async function encrypt(enrollment: Enrollment, unixSeconds: Position): Promise<EncryptedEnrollment> {
    if (!(enrollment instanceof Enrollment) || !(enrollment.uri instanceof EnrollmentUri)) {
        throw new InvalidEnrollmentError('Expected a pending device enrollment.')
    }

    const issuedAt = position(unixSeconds)
    if (issuedAt === null || issuedAt === 0n || issuedAt > maximumPosition - lifetimeSeconds) {
        throw new InvalidEnrollmentError('Encrypted enrollment needs a valid issue time and deadline.')
    }

    const header = 'IEXSETUP1:' + issuedAt + ':'
    const uri = enrollment.uri.reveal()
    const bodyBytes = nonceBytes + Buffer.byteLength(uri) + tagBytes
    const encodedLength = Math.ceil((bodyBytes * 4) / 3)
    if (header.length + encodedLength > maximumPayloadBytes) {
        throw new InvalidEnrollmentError('Encrypted enrollment exceeds one QR symbol.')
    }

    let key: Buffer | undefined
    let plaintext: Buffer | undefined
    try {
        const { xchacha20poly1305 } = await import('@noble/ciphers/chacha.js')
        key = freshBytes(keyBytes)
        const nonce = freshBytes(nonceBytes)
        plaintext = Buffer.from(uri, 'utf8')
        const cipher = xchacha20poly1305(key, nonce, Buffer.from(header, 'ascii'))
        const ciphertext = cipher.encrypt(plaintext)
        const body = Buffer.concat([nonce, ciphertext]).toString('base64url')

        return new EncryptedEnrollment(header + body, issuedAt + lifetimeSeconds, key.toString('base64url'))
    } catch {
        throw new CodeGenerationError('Encrypted enrollment requires @noble/ciphers and secure randomness.')
    } finally {
        // These buffers belong to the issuer operation. Clearing them cannot erase
        // the original link or the encoded key that must remain available to the host.
        key?.fill(0)
        plaintext?.fill(0)
    }
}
