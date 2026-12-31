import { InvalidEnrollmentError } from '../errors.js'
import { isRequestObject } from '../internal/input.js'
import type { Position } from '../internal/positions.js'
import type { CredentialProfile } from '../profiles.js'
import { issueKey, type SharedSecret } from '../secrets/secret.js'
import { importLink } from './parser.js'
import { Enrollment, type Account } from './registration.js'

/**
 * Bind restoration and independent key issuance to one credential profile.
 *
 * Every operation reads the same immutable issuer policy. The resource can
 * be reused across devices since it retains no key, counter or acceptance data.
 */
export abstract class Credential<P extends CredentialProfile> {
    readonly profile: P

    /**
     * Capture the validated profile after the resource has selected its protocol.
     *
     * @param profile SDK-owned settings independent of the caller's options object.
     */
    protected constructor(profile: P) {
        this.profile = Object.freeze(profile)
        Object.freeze(this)
    }

    /**
     * Obtain a new key for a caller that handles its own provisioning.
     *
     * @returns A fresh credential using the key size required by this profile.
     * @throws CodeGenerationError when the local random provider is unavailable.
     */
    generateSecret(): SharedSecret {
        return issueKey(this.profile)
    }

    /**
     * Import a setup URI using this resource's trusted settings.
     *
     * @param uri Original registration link obtained from the intended issuer.
     * @returns The preserved key and labels bound to the complete selected policy.
     * @throws InvalidEnrollmentError for malformed or incompatible credentials.
     */
    import(uri: string): Enrollment<P> {
        return importLink(uri, this.profile)
    }
}

/**
 * Issue an account registration for a time-based, counter or OCRA resource.
 *
 * @param profile Trusted settings for the new credential.
 * @param account Display names and optional local search hint.
 * @param initialCounter Explicit HOTP starting position or null for other profiles.
 * @returns A registration whose URI contains its independently generated key.
 * @throws InvalidEnrollmentError for missing or malformed labels.
 * @throws InvalidCounterError if the initial position cannot advance.
 */
export function issueAccount<P extends CredentialProfile>(
    profile: P,
    account: Account,
    initialCounter: Position | null,
): Enrollment<P> {
    if (!isRequestObject(account)) {
        throw new InvalidEnrollmentError('Expected an enrollment account.')
    }
    const { issuer, accountName, searchDomain } = account
    if (typeof issuer !== 'string') {
        throw new InvalidEnrollmentError('New credentials require an issuer.')
    }
    return new Enrollment(profile, { issuer, label: accountName, searchDomain, initialCounter }, 'issue')
}

/**
 * Create a registration whose identity is the exact service used by Scan.
 *
 * @param profile The service-bound challenge profile.
 * @param serviceId Original ASCII identifier expected in future operation challenges.
 * @param searchDomain Optional hostname for local search, separate from service identity.
 * @returns A Scan registration without account labels or a counter.
 * @throws InvalidEnrollmentError for a malformed identifier or search hint.
 */
export function issueService<P extends { readonly kind: 'scan-v1' }>(
    profile: P,
    serviceId: string,
    searchDomain?: string,
): Enrollment<P> {
    return new Enrollment(
        profile,
        { issuer: null, label: serviceId, searchDomain, initialCounter: null },
        'issue',
    )
}

/**
 * Share one enrollment signature between timed codes and OCRA.
 *
 * HOTP instead requires counter-aware issuance. Scan takes a service
 * identifier. All paths construct the same immutable registration result.
 */
export abstract class AccountCredential<P extends CredentialProfile> extends Credential<P> {
    /**
     * Prepare a fresh pending credential for the named account.
     *
     * @param account Service name, account label and optional search hostname.
     * @returns A protected registration to retain until possession is confirmed.
     * @throws InvalidEnrollmentError if the issuer, account or hint is invalid.
     * @throws CodeGenerationError if no fresh key can be obtained.
     */
    enroll(account: Account): Enrollment<P> {
        return issueAccount(this.profile, account, null)
    }
}
