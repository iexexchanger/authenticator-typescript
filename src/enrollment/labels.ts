import { InvalidEnrollmentError } from '../errors.js'

export const maximumUriBytes = 8192

// Match the device's explicit list, including bidi controls and variation selectors.
const forbidden = new RegExp(
    String.raw`[:\p{Cc}\u00ad\u034f\u061c\u115f-\u1160\u17b4-\u17b5\u180b-\u180f` +
        String.raw`\u200b-\u200f\u2028-\u202e\u2060-\u206f\u3164\ufe00-\ufe0f\ufeff\uffa0\ufff0-\ufffb` +
        String.raw`\u{1bca0}-\u{1bca3}\u{1d173}-\u{1d17a}\u{e0000}-\u{e0fff}]`,
    'u',
)

/** Validate before trimming controls. Limit both forms because NFC can expand some code points. */
export function normalizeLabel(text: string): string {
    if (
        typeof text !== 'string' ||
        text.length > maximumUriBytes ||
        Buffer.byteLength(text) > maximumUriBytes ||
        !text.isWellFormed() ||
        forbidden.test(text)
    ) {
        throw new InvalidEnrollmentError('Invalid enrollment label.')
    }
    // Controls, line separators and BOM were rejected above. Only Unicode spaces can be trimmed.
    const trimmed = text.trim()
    if (!trimmed || Buffer.byteLength(trimmed) > 192) {
        throw new InvalidEnrollmentError('Invalid label length.')
    }
    const canonical = trimmed.normalize('NFC')
    if (Buffer.byteLength(canonical) > 192) {
        throw new InvalidEnrollmentError('The normalized label exceeds 192 bytes.')
    }
    return canonical
}

/** Decode exactly once using URI semantics. A plus sign in an email address is literal. */
export function decodeComponent(raw: string): string {
    try {
        return decodeURIComponent(raw)
    } catch {
        throw new InvalidEnrollmentError('Invalid percent escape or UTF-8 sequence.')
    }
}

/** Preserve rawurlencode's RFC 3986 spelling for the characters left literal by JavaScript. */
export function encodeComponent(text: string): string {
    return encodeURIComponent(text).replace(/[!'()*]/g, (character) => {
        return '%' + character.charCodeAt(0).toString(16).toUpperCase()
    })
}

/** An encoded colon may introduce the issuer. Compare both spellings after NFC normalization. */
export function splitLabel(path: string, queryIssuer: string | undefined) {
    const label = decodeComponent(path)
    const separator = label.indexOf(':')
    if (separator === -1) {
        return { issuer: queryIssuer ?? null, label }
    }
    const prefix = label.slice(0, separator)
    if (
        queryIssuer !== undefined &&
        queryIssuer !== prefix &&
        normalizeLabel(queryIssuer) !== normalizeLabel(prefix)
    ) {
        throw new InvalidEnrollmentError('Issuer and account prefix disagree.')
    }
    return { issuer: prefix, label: label.slice(separator + 1) }
}
