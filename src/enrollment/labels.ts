import { createRequire } from 'node:module'
import { InvalidEnrollmentError } from '../errors.js'

const require = createRequire(import.meta.url)
export const maximumUriBytes = 8192
const maximumLabelBytes = 192
const maximumHostInputBytes = 4096

/**
 * Mirror the device's explicit exclusion ranges for labels.
 *
 * Alongside separators and controls these include bidi overrides, invisible
 * formatting characters and variation selectors that can alter display.
 */
const forbiddenLabelCharacters = new RegExp(
    String.raw`[:\p{Cc}\u00ad\u034f\u061c\u115f-\u1160\u17b4-\u17b5\u180b-\u180f` +
        String.raw`\u200b-\u200f\u2028-\u202e\u2060-\u206f\u3164\ufe00-\ufe0f\ufeff\uffa0\ufff0-\ufffb` +
        String.raw`\u{1bca0}-\u{1bca3}\u{1d173}-\u{1d17a}\u{e0000}-\u{e0fff}]`,
    'u',
)

/**
 * Bound both UTF-16 work in the runtime and UTF-8 storage on the device.
 *
 * @param value Untrusted label, hostname or enrollment link.
 * @param limit Maximum permitted encoded length in bytes.
 * @returns True for nonempty strings that encode without Unicode replacement.
 */
function fitsText(value: unknown, limit: number): value is string {
    return (
        typeof value === 'string' &&
        value.length > 0 &&
        value.length <= limit &&
        value.isWellFormed() &&
        Buffer.byteLength(value) <= limit
    )
}

/**
 * Admit a complete setup link before tokenizing any individual field.
 *
 * @param uri Raw input or the canonical URI produced for a registration.
 * @returns Its actual UTF-8 length for use in the batch budget.
 * @throws InvalidEnrollmentError for malformed strings or values above 8 KiB.
 */
export function measureLink(uri: unknown): number {
    if (typeof uri !== 'string' || uri.length > maximumUriBytes || !uri.isWellFormed()) {
        throw new InvalidEnrollmentError('Expected a well-formed enrollment URI.')
    }
    const size = Buffer.byteLength(uri)
    if (size > maximumUriBytes) {
        throw new InvalidEnrollmentError('Registration exceeds the UTF-8 byte limit.')
    }
    return size
}

/**
 * Establish a display identity using the same ordering as the mobile parser.
 *
 * Reject controls before trimming. Normalization may expand a code point,
 * so both the visible input and the NFC form must fit the profile's budget.
 *
 * @param text A single decoded issuer or account label.
 * @returns A case-preserving NFC label with surrounding spaces removed.
 * @throws InvalidEnrollmentError for malformed text, reserved characters or length.
 */
export function normalizeLabel(text: string): string {
    if (!fitsText(text, maximumUriBytes) || forbiddenLabelCharacters.test(text)) {
        throw new InvalidEnrollmentError('Invalid characters in an enrollment label.')
    }
    const trimmed = text.trim()
    if (!trimmed || Buffer.byteLength(trimmed) > maximumLabelBytes) {
        throw new InvalidEnrollmentError('Expected a label of 1 to 192 bytes.')
    }
    const normalized = trimmed.normalize('NFC')
    if (Buffer.byteLength(normalized) > maximumLabelBytes) {
        throw new InvalidEnrollmentError('The normalized label exceeds 192 bytes.')
    }
    return normalized
}

/**
 * Validate an optional local search hint without performing any DNS lookup.
 *
 * Validate directionality across the entire name, including any Punycode
 * labels. A numeric subdomain that works in an ordinary ASCII name may be
 * rejected by the native reader when another label reads right to left.
 * Process the decoded host once, using strict nontransitional UTS #46 rules.
 * A hint never substitutes for an issuer, service identifier or proof of origin.
 *
 * @param input Bare Unicode or ASCII hostname, omitted for an ordinary enrollment.
 * @returns A lowercase ASCII hostname or null when no search hint was supplied.
 * @throws InvalidEnrollmentError if any label or the complete name is invalid.
 */
export function normalizeDomain(input: string | undefined): string | null {
    if (input === undefined) {
        return null
    }
    if (!fitsText(input, maximumHostInputBytes) || /[\p{Cc}\p{Z}%:/\\@?#]/u.test(input)) {
        throw new InvalidEnrollmentError('Expected a hostname without URL components.')
    }
    // Enrollment and import are synchronous. Resolve the Unicode tables on
    // the first hint and let Node reuse its module cache for later lookups.
    const idna: typeof import('tr46') = require('tr46')
    const host = idna.toASCII(input, {
        checkBidi: true,
        checkHyphens: true,
        checkJoiners: true,
        transitionalProcessing: false,
        useSTD3ASCIIRules: true,
        verifyDNSLength: true,
    })
    if (host === null || !host.includes('.')) {
        throw new InvalidEnrollmentError('Expected a qualified DNS name.')
    }
    const suffix = host.slice(host.lastIndexOf('.') + 1)
    if (!suffix.startsWith('xn--') && !/^[a-z]+$/.test(suffix)) {
        throw new InvalidEnrollmentError('Invalid search domain suffix.')
    }
    return host
}
