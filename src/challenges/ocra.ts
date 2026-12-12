import { AccountCredential } from '../enrollment/credential.js'
import { requireRequest } from '../internal/input.js'
import { matches, numericCode } from '../otp/calculator.js'
import { validateKey, type SharedSecret } from '../secrets/secret.js'

/** Keep leading zeroes in both the original eight-digit question and six-digit answer. */
export interface OcraVerification {
    readonly secret: SharedSecret
    readonly question: string
    readonly response: string
}

const suite = Buffer.from('OCRA-1:HOTP-SHA1-6:QN08\0', 'ascii')

/** Verify the single OCRA suite supported by iEX. The application owns question lifetime and reuse. */
export class Ocra extends AccountCredential<{ readonly kind: 'ocra-qn08' }> {
    /** Bind new registrations and imports to a 20-byte OCRA key. */
    constructor() {
        super({ kind: 'ocra-qn08' })
    }

    /**
     * Encode decimal QN08 as hexadecimal, then pad on the right to the suite's 128-byte field.
     *
     * @param input Shared key, original eight-character question and six-character answer.
     * @returns False for malformed input strings or a mismatch. Check expiry separately.
     * @throws InvalidInputError if the request is missing or is not an object.
     * @throws InvalidSecretError for an OCRA key of any length other than 20 bytes.
     */
    verify(input: OcraVerification): boolean {
        requireRequest(input)
        const { secret, question, response } = input
        validateKey(secret, this.profile)
        if (
            typeof question !== 'string' ||
            !/^[0-9]{8}$/.test(question) ||
            typeof response !== 'string' ||
            response.length !== 6
        ) {
            return false
        }
        const hexadecimal = Number(question).toString(16).padEnd(256, '0')
        const message = Buffer.concat([suite, Buffer.from(hexadecimal, 'hex')])
        return matches(numericCode(secret, 'SHA1', message, 6), response)
    }
}
