import { InvalidInputError } from '../errors.js'

/**
 * Identify named request fields before reading any of them.
 *
 * A JavaScript caller can omit a request or pass an array even when the
 * TypeScript signature requires an object. Each resource validates its own fields.
 *
 * @param value Unclassified application input.
 * @returns True if named fields can be read from a non-array object.
 */
export function isRequestObject(value: unknown): value is object {
    return typeof value === 'object' && value !== null && !Array.isArray(value)
}

/**
 * Separate malformed API calls from ordinary verification failures.
 *
 * A well-formed request with an incorrect response proceeds to the verifier.
 * Errors at this boundary omit the input since it can contain secret material.
 *
 * @param value Request supplied to a generator, challenge builder or verifier.
 * @throws InvalidInputError when the request itself is absent or malformed.
 */
export function requireRequest(value: unknown): asserts value is object {
    if (!isRequestObject(value)) {
        throw new InvalidInputError('Expected a request object.')
    }
}
