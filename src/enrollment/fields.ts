import { InvalidEnrollmentError } from '../errors.js'
import { maximumPosition } from '../internal/positions.js'
import { codeWidth, digestName, TotpProfile, type CredentialProfile } from '../profiles.js'
import { decodeComponent, splitLabel } from './labels.js'

const schemas = new Map<string, readonly string[]>([
    ['otpauth://totp', ['secret', 'issuer', 'algorithm', 'digits', 'period']],
    ['otpauth://hotp', ['secret', 'issuer', 'algorithm', 'digits', 'counter']],
    ['iexauth://mixed-v1', ['secret', 'issuer', 'digits']],
    ['iexauth://letters-v1', ['secret', 'issuer', 'digits']],
    ['iexauth://ocra-qn08', ['secret', 'issuer']],
    ['iexauth://scan-v1', ['secret']],
])

/** Reject unknown or duplicate fields before resolving defaults. Names must appear literally. */
function parseFields(scheme: string, query: string): Map<string, string> {
    const schema = schemas.get(scheme)
    if (!schema) {
        throw new InvalidEnrollmentError('Unsupported enrollment format.')
    }
    const pairs = query.split('&', schema.length + 1)
    if (pairs.length > schema.length) {
        throw new InvalidEnrollmentError('Too many enrollment fields.')
    }
    const fields = new Map<string, string>()
    for (const pair of pairs) {
        const separator = pair.indexOf('=')
        const name = pair.slice(0, separator)
        const raw = pair.slice(separator + 1)
        if (separator <= 0 || !schema.includes(name) || fields.has(name) || !raw) {
            throw new InvalidEnrollmentError('Missing, duplicate or unexpected enrollment field.')
        }
        if (name === 'digits' && scheme.startsWith('iexauth://') && raw.length !== 1) {
            throw new InvalidEnrollmentError('Text widths require one literal digit.')
        }
        fields.set(name, decodeComponent(raw))
    }
    return fields
}

/** Bound significant digits before parsing. Preserve exact 64-bit counters, including zero. */
function decimal(input: string): bigint {
    if (!/^[0-9]+$/.test(input)) {
        throw new InvalidEnrollmentError('Invalid unsigned decimal field.')
    }
    const significant = input.replace(/^0+/, '') || '0'
    if (significant.length > 19) {
        throw new InvalidEnrollmentError('Decimal field exceeds the integer range.')
    }
    const value = BigInt(significant)
    if (value > maximumPosition) {
        throw new InvalidEnrollmentError('Decimal field exceeds the integer range.')
    }
    return value
}

/** A standard link carries public parameters but cannot grant the stricter iEX key policy. */
function publicProfile(scheme: string, fields: ReadonlyMap<string, string>): CredentialProfile {
    if (scheme === 'iexauth://scan-v1') {
        return Object.freeze({ kind: 'scan-v1' })
    }
    if (scheme === 'iexauth://ocra-qn08') {
        return Object.freeze({ kind: 'ocra-qn08' })
    }
    if (scheme === 'iexauth://mixed-v1' || scheme === 'iexauth://letters-v1') {
        const length = codeWidth(Number(decimal(fields.get('digits') ?? '8')))
        const kind = scheme === 'iexauth://mixed-v1' ? 'mixed-v1' : 'letters-v1'
        return Object.freeze({ kind, length })
    }

    const algorithmText = fields.get('algorithm') ?? 'SHA1'
    if (!/^[a-zA-Z0-9]+$/.test(algorithmText)) {
        throw new InvalidEnrollmentError('Invalid algorithm name.')
    }
    const algorithm = digestName(algorithmText.toUpperCase())
    const digits = codeWidth(Number(decimal(fields.get('digits') ?? '6')))
    if (scheme === 'otpauth://hotp') {
        if (algorithm !== 'SHA1') {
            throw new InvalidEnrollmentError('HOTP requires SHA1.')
        }
        return Object.freeze({ kind: 'hotp', digits })
    }

    const periodSeconds = Number(decimal(fields.get('period') ?? '30'))
    return TotpProfile.custom({ algorithm, digits, periodSeconds })
}

/** Split the original bytes before decoding so escaped slashes and question marks remain label data. */
export function readFields(uri: string) {
    if (!uri.isWellFormed() || uri.includes('#')) {
        throw new InvalidEnrollmentError('Invalid enrollment URI characters.')
    }
    const parts = /^((?:otpauth|iexauth):\/\/[a-z0-9-]+)\/([^/?]+)\?([^\n]+)$/.exec(uri)
    if (!parts?.[1] || !parts[2] || !parts[3]) {
        throw new InvalidEnrollmentError('Invalid enrollment URI structure.')
    }
    const scheme = parts[1]
    const fields = parseFields(scheme, parts[3])
    const encodedKey = fields.get('secret')
    if (encodedKey === undefined) {
        throw new InvalidEnrollmentError('A registration key is required.')
    }
    const profile = publicProfile(scheme, fields)
    const identity = splitLabel(parts[2], fields.get('issuer'))
    const counter = fields.get('counter')
    return {
        profile,
        encodedKey,
        ...identity,
        initialCounter: counter === undefined ? null : decimal(counter),
    }
}
