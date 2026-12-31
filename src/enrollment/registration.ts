import { InvalidEnrollmentError } from '../errors.js'
import { isIdentifier } from '../internal/identifier.js'
import { counterPosition, type Position } from '../internal/positions.js'
import { Redacted, SensitiveText } from '../internal/sensitive.js'
import type { CredentialProfile } from '../profiles.js'
import { issueKey, validateKey, type SharedSecret } from '../secrets/secret.js'
import { measureLink, normalizeDomain, normalizeLabel } from './labels.js'
import { encodeLink } from './protocol.js'

/**
 * A local setup payload containing a key or an encrypted enrollment frame.
 *
 * Only the authorized display or a trusted renderer should receive the
 * disclosed value. Ordinary inspection inherits the SDK's redaction policy.
 */
export class EnrollmentUri extends SensitiveText {
    /**
     * Distinguish setup data from other text credentials in renderer signatures.
     *
     * @returns The fixed enrollment discriminator.
     */
    get kind(): 'enrollment' {
        return 'enrollment'
    }
}

/**
 * Labels selected by the issuer for a new account-based credential.
 *
 * The optional hostname is solely for local search. The client performs no
 * lookup and treats the hostname independently of the issuer's identity.
 */
export interface Account {
    readonly issuer: string
    readonly accountName: string
    readonly searchDomain?: string
}

/**
 * Connect account profiles to their result fields.
 *
 * Imported standard links can omit an issuer. Only HOTP registrations
 * carry a counter, including the valid starting position of zero.
 */
interface AccountFields<Counter extends bigint | null> {
    readonly issuer: string | null
    readonly accountName: string
    readonly serviceId: null
    readonly initialCounter: Counter
}

/**
 * Keep resource-specific return types precise after both issuance and import.
 *
 * A Scan display label is an exact service identifier. Account-based formats
 * carry human-readable labels that use the device's normalization rules.
 */
type EnrollmentFields = Record<
    Exclude<CredentialProfile['kind'], 'hotp' | 'scan-v1'>,
    AccountFields<null>
> & {
    readonly hotp: AccountFields<bigint>
    readonly 'scan-v1': {
        readonly issuer: null
        readonly accountName: null
        readonly serviceId: string
        readonly initialCounter: null
    }
}

/**
 * Carry candidate values from the issuance request or URI reader.
 *
 * Explicit absence keeps counter and issuer handling the same for both paths.
 * The optional hint is validated before any new credential material is issued.
 */
interface EnrollmentInput {
    readonly issuer: string | null
    readonly label: string
    readonly initialCounter: Position | null
    readonly searchDomain: string | undefined
}

/**
 * Resolve a starting counter under the selected protocol's rules.
 *
 * @param profile Validated settings for this device.
 * @param initialCounter Caller-supplied position or the decoded URI field.
 * @returns A usable position for HOTP and null for any other credential.
 * @throws InvalidEnrollmentError if a required field is absent or misplaced.
 * @throws InvalidCounterError if a supplied position has no legal successor.
 */
function startingPosition(profile: CredentialProfile, initialCounter: Position | null): bigint | null {
    if (profile.kind === 'hotp') {
        if (initialCounter === null) {
            throw new InvalidEnrollmentError('HOTP enrollment requires a starting counter.')
        }
        return counterPosition(initialCounter, true)
    }
    if (initialCounter !== null) {
        throw new InvalidEnrollmentError('Only HOTP can carry a starting counter.')
    }
    return null
}

/**
 * Return a frozen registration whose URI, key and profile describe one credential.
 *
 * The application retains the same protected key throughout confirmation.
 * A generic import preserves the encoded policy. A bound import retains the
 * complete trusted policy, including restrictions absent from the wire format.
 */
export class Enrollment<P extends CredentialProfile = CredentialProfile> extends Redacted {
    readonly profile: P
    readonly secret: SharedSecret
    readonly issuer: EnrollmentFields[P['kind']]['issuer']
    readonly accountName: EnrollmentFields[P['kind']]['accountName']
    readonly serviceId: EnrollmentFields[P['kind']]['serviceId']
    readonly initialCounter: EnrollmentFields[P['kind']]['initialCounter']
    readonly searchDomain: string | null
    readonly uri: EnrollmentUri

    /**
     * Apply the same validation rules to local and imported registrations.
     *
     * @param profile Immutable issuer settings or the validated wire profile.
     * @param input Labels, optional hostname and starting counter.
     * @param key The original credential or an explicit request for a fresh key.
     * @throws InvalidEnrollmentError for incompatible identity fields or an oversized URI.
     * @throws InvalidSecretError if the original key violates the selected policy.
     * @throws CodeGenerationError when a new registration cannot obtain randomness.
     */
    constructor(profile: P, input: EnrollmentInput, key: SharedSecret | 'issue') {
        super()
        this.profile = profile
        this.initialCounter = startingPosition(profile, input.initialCounter)
        this.searchDomain = normalizeDomain(input.searchDomain)
        if (profile.kind === 'scan-v1') {
            if (input.issuer !== null || !isIdentifier(input.label)) {
                throw new InvalidEnrollmentError('Scan requires a service identifier without an issuer.')
            }
            this.serviceId = input.label
            this.issuer = null
            this.accountName = null
        } else {
            this.serviceId = null
            this.issuer = input.issuer === null ? null : normalizeLabel(input.issuer)
            this.accountName = normalizeLabel(input.label)
        }

        this.secret = key === 'issue' ? issueKey(profile) : key
        validateKey(this.secret, profile)
        const link = encodeLink(this)
        measureLink(link)
        this.uri = new EnrollmentUri(link)
        Object.freeze(this)
    }
}
