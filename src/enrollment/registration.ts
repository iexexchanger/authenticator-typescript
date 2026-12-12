import { InvalidEnrollmentError } from '../errors.js'
import { isIdentifier } from '../internal/identifier.js'
import { counterPosition, type Position } from '../internal/positions.js'
import { Redacted, SensitiveText } from '../internal/sensitive.js'
import type { CredentialProfile, HotpProfile, TotpProfile, TextProfile } from '../profiles.js'
import { validateKey, type SharedSecret } from '../secrets/secret.js'
import { encodeComponent, maximumUriBytes, normalizeLabel } from './labels.js'

/** A setup link embeds the complete registration key. Reveal only to a trusted display or renderer. */
export class EnrollmentUri extends SensitiveText {
    /** A setup URI is distinct from a numeric token even when both wrap protected text. */
    get kind(): 'enrollment' {
        return 'enrollment'
    }
}

/** User-visible labels for a new account. Scan uses a service ID instead. */
export interface Account {
    readonly issuer: string
    readonly accountName: string
}

/** An imported account may omit its issuer. Only counter-based credentials carry a position. */
interface AccountFields<Profile extends CredentialProfile, Counter extends bigint | null = null> {
    readonly profile: Profile
    readonly issuer: string | null
    readonly accountName: string
    readonly serviceId: null
    readonly initialCounter: Counter
}

/** Each row describes the validated shape. Extra properties of a caller's profile are never retained. */
export interface EnrollmentFields {
    readonly totp: AccountFields<TotpProfile>
    readonly hotp: AccountFields<HotpProfile, bigint>
    readonly 'mixed-v1': AccountFields<TextProfile<'mixed-v1'>>
    readonly 'letters-v1': AccountFields<TextProfile<'letters-v1'>>
    readonly 'ocra-qn08': AccountFields<{ readonly kind: 'ocra-qn08' }>
    readonly 'scan-v1': {
        readonly profile: { readonly kind: 'scan-v1' }
        readonly issuer: null
        readonly accountName: null
        readonly serviceId: string
        readonly initialCounter: null
    }
}

/** Exact result of issuance or import, including the normalized identity and original key policy. */
export class Enrollment<P extends CredentialProfile = CredentialProfile> extends Redacted {
    readonly profile: P
    readonly secret: SharedSecret
    readonly issuer: EnrollmentFields[P['kind']]['issuer']
    readonly accountName: EnrollmentFields[P['kind']]['accountName']
    readonly serviceId: EnrollmentFields[P['kind']]['serviceId']
    readonly initialCounter: EnrollmentFields[P['kind']]['initialCounter']
    readonly uri: EnrollmentUri

    /** Enforce the same key, identity and position rules on both enrollment paths. */
    constructor(
        profile: P,
        secret: SharedSecret,
        issuer: string | null,
        label: string,
        initialCounter: Position | null,
    ) {
        super()
        validateKey(secret, profile)
        this.profile = profile
        this.secret = secret
        if (profile.kind === 'hotp') {
            if (initialCounter === null) {
                throw new InvalidEnrollmentError('HOTP needs an initial counter.')
            }
            this.initialCounter = counterPosition(initialCounter, true)
        } else {
            if (initialCounter !== null) {
                throw new InvalidEnrollmentError('Only HOTP has an initial counter.')
            }
            this.initialCounter = null
        }

        if (profile.kind === 'scan-v1') {
            if (issuer !== null || !isIdentifier(label)) {
                throw new InvalidEnrollmentError('Scan requires a service ID without an issuer.')
            }
            this.issuer = null
            this.accountName = null
            this.serviceId = label
        } else {
            this.issuer = issuer === null ? null : normalizeLabel(issuer)
            this.accountName = normalizeLabel(label)
            this.serviceId = null
        }
        this.uri = encodeRegistration(this)
        Object.freeze(this)
    }
}

/** Use a stable field order so that PHP and TypeScript produce byte-identical canonical links. */
function encodeRegistration(registration: Enrollment): EnrollmentUri {
    const { profile, issuer, secret, accountName, serviceId, initialCounter } = registration
    const name = accountName ?? serviceId
    if (name === null) {
        throw new InvalidEnrollmentError('Missing registration label.')
    }
    let label = encodeComponent(name)
    const fields = ['secret=' + secret.revealBase32()]
    if (issuer !== null) {
        const encoded = encodeComponent(issuer)
        label = encoded + ':' + label
        fields.push('issuer=' + encoded)
    }
    let scheme = 'iexauth://'
    switch (profile.kind) {
        case 'totp':
            scheme = 'otpauth://'
            fields.push(
                'algorithm=' + profile.algorithm,
                'digits=' + profile.digits,
                'period=' + profile.periodSeconds,
            )
            break
        case 'hotp':
            scheme = 'otpauth://'
            fields.push('algorithm=SHA1', 'digits=' + profile.digits, 'counter=' + initialCounter)
            break
        case 'mixed-v1':
        case 'letters-v1':
            fields.push('digits=' + profile.length)
            break
    }
    const uri = scheme + profile.kind + '/' + label + '?' + fields.join('&')
    if (uri.length > maximumUriBytes) {
        throw new InvalidEnrollmentError('Encoded enrollment URI exceeds the size limit.')
    }
    return new EnrollmentUri(uri)
}
