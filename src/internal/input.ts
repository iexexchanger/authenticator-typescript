import { InvalidInputError } from '../errors.js'

/** A JavaScript caller can pass primitives or arrays even when the public signature requires an object. */
export function isRequestObject(value: unknown): boolean {
    return value !== null && typeof value === 'object' && !Array.isArray(value)
}

/**
 * Check the request before destructuring it, keeping errors independent of the submitted data.
 * Domain-specific validators own the fields. A malformed token inside a valid request still counts
 * as an ordinary mismatch and follows the verifier's null or false return contract.
 */
export function requireRequest(value: unknown): void {
    if (!isRequestObject(value)) {
        throw new InvalidInputError('Expected a request object.')
    }
}
