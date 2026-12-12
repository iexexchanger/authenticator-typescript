import { InvalidEnrollmentError } from '../errors.js'
import type { Position } from '../internal/positions.js'
import type { CredentialProfile } from '../profiles.js'
import { issueKey, type SharedSecret } from '../secrets/secret.js'
import { parseRegistration } from './parser.js'
import { Enrollment, type Account } from './registration.js'

/** Common operations for a stateless module that owns a validated, immutable issuer profile. */
export abstract class Credential<P extends CredentialProfile> {
    readonly profile: P

    /** Capture settings only. Keys and replay history belong to individual callers. */
    protected constructor(profile: P) {
        this.profile = Object.freeze(profile)
        Object.freeze(this)
    }

    /**
     * Create a key of the exact size used by this profile's enrollment flow.
     *
     * @returns A fresh credential with separate byte and Base32 accessors.
     * @throws CodeGenerationError if the system random source is unavailable.
     */
    generateSecret(): SharedSecret {
        return issueKey(this.profile)
    }

    /**
     * Import only links whose settings and key satisfy the selected module.
     *
     * @param uri Exact setup link obtained from the intended issuer.
     * @returns A canonical registration preserving its key and the module's key policy.
     * @throws InvalidEnrollmentError for malformed or incompatible registrations.
     */
    import(uri: string): Enrollment<P> {
        return parseRegistration(uri, this.profile)
    }
}

/**
 * Every account-based issuance requires an issuer, even though a legacy import may omit one.
 * Capture the supplied labels once before generating a key. Only HOTP supplies an initial counter.
 */
export function issueAccount<P extends CredentialProfile>(
    profile: P,
    account: Account,
    initialCounter: Position | null,
): Enrollment<P> {
    const issuer = account?.issuer
    if (typeof issuer !== 'string') {
        throw new InvalidEnrollmentError('An issuer is required.')
    }
    const { accountName } = account
    return new Enrollment(profile, issueKey(profile), issuer, accountName, initialCounter)
}

/** Timed and OCRA enrollment share the same issuer and account identity contract. */
export abstract class AccountCredential<P extends CredentialProfile> extends Credential<P> {
    /**
     * Issue a fresh credential. Store its key and settings until possession is confirmed.
     *
     * @param account UTF-8 issuer and account labels for display on the device.
     * @returns A registration with a manual key and an equivalent setup URI.
     * @throws InvalidEnrollmentError if either label is invalid.
     * @throws CodeGenerationError if the host cannot issue a new key.
     */
    enroll(account: Account): Enrollment<P> {
        return issueAccount(this.profile, account, null)
    }
}
