import { AccountCredential } from '../enrollment/credential.js'
import { requireRequest } from '../internal/input.js'
import { numericCode } from '../internal/otp/calculator.js'
import { matches, submittedToken } from '../internal/otp/matching.js'
import { validateKey, type SharedSecret } from '../secrets/secret.js'

/**
 * Supply the original eight-digit decimal question and the submitted six-digit answer.
 * Keep both as strings to preserve leading zeroes. The application binds the question
 * to a pending operation, enforces its lifetime and records successful use.
 */
export interface OcraVerification {
    readonly secret: SharedSecret
    readonly question: string
    readonly response: string
}

const suite = Buffer.from('OCRA-1:HOTP-SHA1-6:QN08\0', 'ascii')

/**
 * Encode the bounded decimal question as hexadecimal digits, then pad on the right
 * to 256 digits before decoding the 128-byte question field. The suite identifier
 * ends with the required NUL separator. No counter or timestamp enters this suite.
 *
 * @param question Exactly eight ASCII digits already checked by the verifier.
 * @returns The full RFC 6287 message for OCRA-1:HOTP-SHA1-6:QN08.
 */
function encodeQuestion(question: string): Buffer {
    const hexadecimal = Number(question).toString(16).padEnd(256, '0')
    const questionBytes = Buffer.from(hexadecimal, 'hex')
    return Buffer.concat([suite, questionBytes])
}

/**
 * Verify the OCRA QN08 suite for a device registered with a 20-byte key.
 * The host controls question issuance and replay state. Repeating a comparison
 * with the same inputs therefore yields the same result.
 */
export class Ocra extends AccountCredential<{ readonly kind: 'ocra-qn08' }> {
    /**
     * Bind enrollment and import to the fixed QN08 suite. Both its SHA-1 digest
     * and answer width are determined by the suite identifier.
     */
    constructor() {
        super({ kind: 'ocra-qn08' })
    }

    /**
     * Compare an answer against the original decimal question. The result only
     * reports possession of a matching answer for the supplied challenge.
     *
     * @param input Shared key, original eight-character question and six-character answer.
     * @returns False for malformed input strings or a mismatch. Check expiry separately.
     * @throws InvalidInputError if the request is missing or is not an object.
     * @throws InvalidSecretError for an OCRA key of any length other than 20 bytes.
     * @throws CodeGenerationError if the HMAC provider cannot compute the answer.
     */
    verify(input: OcraVerification): boolean {
        requireRequest(input)
        const { secret, question, response } = input
        validateKey(secret, this.profile)
        if (typeof question !== 'string' || !/^[0-9]{8}$/.test(question)) {
            return false
        }
        const token = submittedToken(response, 6)
        if (token === null) {
            return false
        }

        const message = encodeQuestion(question)
        const expected = numericCode(secret, 'SHA1', message, 6)
        return matches(expected, token)
    }
}
