/** Scan identifiers are exact ASCII protocol values. Trimming or normalization changes identity. */
export function isIdentifier(input: string): boolean {
    return typeof input === 'string' && /^[A-Za-z0-9._@-]{1,96}$/.test(input)
}
