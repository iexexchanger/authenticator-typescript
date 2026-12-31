import { InvalidEnrollmentError } from '../errors.js'
import { maximumPosition } from '../internal/positions.js'
import { codeWidth, digestName, TotpProfile, type CredentialProfile } from '../profiles.js'
import { normalizeLabel } from './labels.js'
import type { Enrollment } from './registration.js'

/**
 * Every credential kind must have a corresponding wire format.
 * The compiler flags missing formats when another profile is introduced.
 */
type Kind = CredentialProfile['kind']

/**
 * The ordered field list is both the parser allowlist and the canonical output order.
 * A field omitted by an issuer acquires a default only in the profile decoder.
 */
interface Format {
    readonly prefix: string
    readonly fields: readonly string[]
}

const formats: Record<Kind, Format> = {
    totp: {
        prefix: 'otpauth://totp',
        fields: ['secret', 'issuer', 'algorithm', 'digits', 'period', 'iex_domain'],
    },
    hotp: {
        prefix: 'otpauth://hotp',
        fields: ['secret', 'issuer', 'algorithm', 'digits', 'counter', 'iex_domain'],
    },
    'mixed-v1': { prefix: 'iexauth://mixed-v1', fields: ['secret', 'issuer', 'digits', 'iex_domain'] },
    'letters-v1': { prefix: 'iexauth://letters-v1', fields: ['secret', 'issuer', 'digits', 'iex_domain'] },
    'ocra-qn08': { prefix: 'iexauth://ocra-qn08', fields: ['secret', 'issuer', 'iex_domain'] },
    'scan-v1': { prefix: 'iexauth://scan-v1', fields: ['secret', 'iex_domain'] },
}

/**
 * Restrict runtime protocol names to the same closed set used by TypeScript.
 *
 * @param kind Literal authority component from the URI.
 * @returns True when the decoder knows the exact protocol version.
 */
function isKind(kind: string): kind is Kind {
    return Object.hasOwn(formats, kind)
}

/**
 * Decode a component once after structural delimiters have been consumed.
 *
 * @param raw Encoded path label or query value. Literal plus signs are data.
 * @returns The decoded Unicode string, preserving any remaining percent signs.
 * @throws InvalidEnrollmentError for an invalid escape or malformed UTF-8.
 */
function decode(raw: string): string {
    try {
        return decodeURIComponent(raw)
    } catch {
        throw new InvalidEnrollmentError('Invalid percent escape or UTF-8 sequence.')
    }
}

/**
 * Match RFC 3986 escaping used by the independent PHP writer.
 *
 * @param text Validated label or field value without prior URI encoding.
 * @returns ASCII text with uppercase percent escapes for reserved characters.
 */
function encode(text: string): string {
    return encodeURIComponent(text).replace(/[!'()*]/g, (character) => {
        const octet = character.charCodeAt(0).toString(16).toUpperCase()
        return '%' + octet
    })
}

/**
 * Parse only literal names declared by the selected enrollment schema.
 *
 * The first equals sign separates a field because a padded Base32 key can
 * contain additional ones. Text protocol widths must be a literal digit.
 *
 * @param kind Protocol selected by the validated scheme and authority.
 * @param query Original query bytes before percent decoding.
 * @returns Distinct decoded values with their original field names.
 * @throws InvalidEnrollmentError for an unsupported, missing or repeated field.
 */
function readQuery(kind: Kind, query: string): ReadonlyMap<string, string> {
    const allowed = formats[kind].fields
    const pairs = query.split('&', allowed.length + 1)
    if (pairs.length > allowed.length) {
        throw new InvalidEnrollmentError('Too many enrollment fields.')
    }
    const values = new Map<string, string>()
    for (const pair of pairs) {
        const separator = pair.indexOf('=')
        if (separator <= 0 || separator === pair.length - 1) {
            throw new InvalidEnrollmentError('Each enrollment field requires a name and value.')
        }
        const field = pair.slice(0, separator)
        if (!allowed.includes(field) || values.has(field)) {
            throw new InvalidEnrollmentError('Unexpected or repeated enrollment field.')
        }
        const raw = pair.slice(separator + 1)
        if (field === 'digits' && (kind === 'mixed-v1' || kind === 'letters-v1') && raw.length !== 1) {
            throw new InvalidEnrollmentError('Text widths require one literal digit.')
        }
        values.set(field, decode(raw))
    }
    return values
}

/**
 * Recover a nonnegative integer without ever passing through floating point.
 *
 * @param text Decoded decimal digits with optional leading zeros.
 * @returns The exact signed-64-bit position, including zero.
 * @throws InvalidEnrollmentError for non-decimal input or an out-of-range value.
 */
function decimal(text: string): bigint {
    if (!/^[0-9]+$/.test(text)) {
        throw new InvalidEnrollmentError('Expected an unsigned decimal field.')
    }
    const significant = text.replace(/^0+/, '') || '0'
    if (significant.length > 19) {
        throw new InvalidEnrollmentError('Too many significant decimal digits.')
    }
    const value = BigInt(significant)
    if (value > maximumPosition) {
        throw new InvalidEnrollmentError('Decimal field exceeds the integer range.')
    }
    return value
}

/**
 * Interpret only settings expressible on the wire.
 *
 * A standard TOTP link cannot declare the iEX key policy. The credential
 * selected by the application supplies that policy during a bound import.
 *
 * @param kind Supported protocol name from the link.
 * @param fields Once-decoded values admitted by its schema.
 * @returns Immutable settings using defaults only where the protocol defines them.
 * @throws InvalidEnrollmentError for an unsupported algorithm or numeric field.
 * @throws InvalidProfileError when a profile rejects its effective settings.
 */
function readProfile(kind: Kind, fields: ReadonlyMap<string, string>): CredentialProfile {
    switch (kind) {
        case 'scan-v1':
        case 'ocra-qn08':
            return Object.freeze({ kind })
        case 'mixed-v1':
        case 'letters-v1': {
            const length = codeWidth(Number(decimal(fields.get('digits') ?? '8')))
            return Object.freeze({ kind, length })
        }
        case 'hotp':
        case 'totp': {
            const name = fields.get('algorithm') ?? 'SHA1'
            if (!/^[A-Za-z0-9]+$/.test(name)) {
                throw new InvalidEnrollmentError('Expected an ASCII algorithm name.')
            }
            const algorithm = digestName(name.toUpperCase())
            const digits = codeWidth(Number(decimal(fields.get('digits') ?? '6')))
            if (kind === 'hotp') {
                if (algorithm !== 'SHA1') {
                    throw new InvalidEnrollmentError('HOTP requires SHA1.')
                }
                return Object.freeze({ kind, digits })
            }
            const periodSeconds = Number(decimal(fields.get('period') ?? '30'))
            return TotpProfile.custom({ algorithm, digits, periodSeconds })
        }
    }
}

/**
 * Extract the display name and compare both possible issuer declarations.
 *
 * @param path Raw path without the slash or query.
 * @param declared Optional decoded issuer from the query.
 * @returns The original account component and its issuer, if supplied.
 * @throws InvalidEnrollmentError for conflicting normalized issuer names.
 */
function readIdentity(path: string, declared: string | undefined) {
    const text = decode(path)
    const separator = text.indexOf(':')
    if (separator === -1) {
        return { issuer: declared ?? null, label: text }
    }
    const issuer = text.slice(0, separator)
    if (declared !== undefined && normalizeLabel(issuer) !== normalizeLabel(declared)) {
        throw new InvalidEnrollmentError('Issuer and account prefix disagree.')
    }
    return { issuer, label: text.slice(separator + 1) }
}

/**
 * Split raw structural characters before interpreting any escaped content.
 *
 * @param uri A size-checked registration link. The raw bytes remain local.
 * @returns The settings, candidate key and identity for final policy validation.
 * @throws InvalidEnrollmentError for malformed structure or missing required fields.
 */
export function decodeLink(uri: string) {
    const parts = /^((?:otpauth|iexauth):\/\/([a-z0-9-]+))\/([^/?#]+)\?([^\n#]+)$/.exec(uri)
    const kind = parts?.[2]
    const path = parts?.[3]
    const query = parts?.[4]
    if (!kind || !path || !query || !isKind(kind) || formats[kind].prefix !== parts?.[1]) {
        throw new InvalidEnrollmentError('Unrecognized registration URI.')
    }
    const fields = readQuery(kind, query)
    const encodedKey = fields.get('secret')
    if (encodedKey === undefined) {
        throw new InvalidEnrollmentError('A registration requires a key.')
    }
    const counter = fields.get('counter')
    return {
        profile: readProfile(kind, fields),
        encodedKey,
        ...readIdentity(path, fields.get('issuer')),
        initialCounter: counter === undefined ? null : decimal(counter),
        searchDomain: fields.get('iex_domain'),
    }
}

/**
 * Serialize effective fields in the order defined by the same schema as parsing.
 *
 * @param enrollment A registration whose key, labels and moving factor were checked.
 * @returns The sensitive registration URI for use inside a protected wrapper.
 * @throws InvalidEnrollmentError if the registration has no display identity.
 */
export function encodeLink(enrollment: Enrollment): string {
    const { profile, issuer, accountName, serviceId, initialCounter, searchDomain } = enrollment
    const label = accountName ?? serviceId
    if (label === null) {
        throw new InvalidEnrollmentError('Missing registration identity.')
    }
    const format = formats[profile.kind]
    const prefix = issuer === null ? '' : encode(issuer) + ':'
    const values = new Map<string, string>()
    values.set('secret', enrollment.secret.revealBase32())
    if (issuer !== null) {
        values.set('issuer', issuer)
    }
    if (profile.kind === 'totp') {
        values.set('algorithm', profile.algorithm)
        values.set('period', profile.periodSeconds.toString())
    }
    if (initialCounter !== null) {
        values.set('algorithm', 'SHA1')
        values.set('counter', initialCounter.toString())
    }
    if ('digits' in profile) {
        values.set('digits', profile.digits.toString())
    }
    if ('length' in profile) {
        values.set('digits', profile.length.toString())
    }
    if (searchDomain !== null) {
        values.set('iex_domain', searchDomain)
    }
    const query: string[] = []
    for (const field of format.fields) {
        const value = values.get(field)
        if (value !== undefined) {
            query.push(field + '=' + encode(value))
        }
    }
    return format.prefix + '/' + prefix + encode(label) + '?' + query.join('&')
}
