/**
 * Check the shared grammar for service and operation identifiers.
 *
 * These values are compared byte-for-byte during Scan verification. A display
 * name normalizer could alter their meaning by trimming or changing case.
 *
 * @param input Unmodified identifier from a request or decoded enrollment.
 * @returns True for one to 96 ASCII characters in the Scan alphabet.
 */
export function isIdentifier(input: unknown): input is string {
    return typeof input === 'string' && /^[A-Za-z0-9._@-]{1,96}$/.test(input)
}
