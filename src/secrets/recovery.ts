import { InvalidRecoveryCodeCountError } from '../errors.js'
import { SensitiveText } from '../internal/sensitive.js'
import { encodeBase32 } from './base32.js'
import { freshBytes } from './secret.js'

/**
 * Generate one independent recovery value without deriving it from an OTP key.
 *
 * @returns A protected 26-symbol representation of 128 freshly generated bits.
 * @throws CodeGenerationError when locally generated random bytes are unavailable.
 */
function issueRecoveryCode(): SensitiveText {
    const material = freshBytes(16)
    try {
        return new SensitiveText(encodeBase32(material))
    } finally {
        material.fill(0)
    }
}

/**
 * Issue replacement recovery credentials independently of every device profile.
 *
 * The application owns delivery, protected storage, atomic redemption and
 * revocation of any previously issued set. No batch is retained by the SDK.
 */
export const recoveryCodes = Object.freeze({
    /**
     * Prepare a complete batch for a single authorized disclosure.
     *
     * @param count Whole number of codes, from one through 100. Defaults to ten.
     * @returns A frozen list of protected values in issuance order.
     * @throws InvalidRecoveryCodeCountError for an unsupported batch size.
     * @throws CodeGenerationError if the provider fails while filling the batch.
     */
    generate(count = 10): readonly SensitiveText[] {
        if (!Number.isInteger(count) || count < 1 || count > 100) {
            throw new InvalidRecoveryCodeCountError('A recovery batch requires 1 to 100 entries.')
        }
        const codes = Array.from({ length: count }, issueRecoveryCode)
        return Object.freeze(codes)
    },
})
