import {
    InvalidCounterError,
    InvalidEnrollmentError,
    InvalidProfileError,
    InvalidSecretError,
} from '../errors.js'
import { sameSettings, type CredentialProfile } from '../profiles.js'
import { secrets } from '../secrets/secret.js'
import { encrypt } from './encrypted.js'
import { measureLink } from './labels.js'
import { decodeLink } from './protocol.js'
import { Enrollment } from './registration.js'

const maximumBatchItems = 64
const maximumBatchBytes = 256 * 1024

/**
 * Complete one import after admission of its original bytes.
 *
 * Bound imports compare public settings before applying trusted key policy.
 * A failed import never substitutes a freshly generated credential or exposes
 * a provider error carrying material from the original link.
 *
 * @param uri Original setup link already admitted by its caller.
 * @param expected A trusted resource profile when one has been selected.
 * @returns A validated registration with its original key and canonical URI.
 * @throws InvalidEnrollmentError for malformed or incompatible setup data.
 */
function restore<P extends CredentialProfile>(uri: string, expected: P): Enrollment<P>
function restore(uri: string): Enrollment
function restore(uri: string, expected?: CredentialProfile): Enrollment {
    try {
        const fields = decodeLink(uri)
        if (expected !== undefined && !sameSettings(fields.profile, expected)) {
            throw new InvalidEnrollmentError('Registration does not match the selected profile.')
        }
        const secret = secrets.fromBase32(fields.encodedKey)
        return new Enrollment(expected ?? fields.profile, fields, secret)
    } catch (error) {
        if (
            error instanceof InvalidCounterError ||
            error instanceof InvalidProfileError ||
            error instanceof InvalidSecretError
        ) {
            throw new InvalidEnrollmentError('Invalid registration settings or credential.')
        }
        throw error
    }
}

/**
 * Select the profile-bound import path used by a credential resource.
 *
 * @param uri Unclassified input from a setup form or local reader.
 * @param expected Trusted settings selected by the application.
 * @returns A registration narrowed to the expected credential kind.
 * @throws InvalidEnrollmentError when the supplied link or profile binding fails.
 */
export function importLink<P extends CredentialProfile>(uri: string, expected: P): Enrollment<P> {
    measureLink(uri)
    return restore(uri, expected)
}

/**
 * Admit one bounded sequence before importing any of its entries.
 *
 * Read the original length and each slot exactly once. Accessors on a
 * caller-owned array can change subsequent reads or append new positions.
 * The parser receives exactly the strings whose byte counts were admitted.
 *
 * @param uris Ordered input proposed for one all-or-nothing import.
 * @returns A local snapshot with at most 64 links and 256 KiB of UTF-8 data.
 * @throws InvalidEnrollmentError when any individual or aggregate limit fails.
 */
function admitBatch(uris: readonly string[]): string[] {
    if (!Array.isArray(uris)) {
        throw new InvalidEnrollmentError('Expected an enrollment list.')
    }
    const count = uris.length
    if (!Number.isInteger(count) || count < 1 || count > maximumBatchItems) {
        throw new InvalidEnrollmentError('Expected between 1 and 64 enrollment links.')
    }
    const accepted: string[] = []
    let bytes = 0
    for (let index = 0; index < count; index++) {
        const link: unknown = uris[index]
        if (typeof link !== 'string') {
            throw new InvalidEnrollmentError('Each enrollment link must be a string.')
        }
        bytes += measureLink(link)
        if (bytes > maximumBatchBytes) {
            throw new InvalidEnrollmentError('Registration batch exceeds 256 KiB.')
        }
        accepted.push(link)
    }
    return accepted
}

/**
 * Keep the unclassified readers distinct from profile-bound imports.
 *
 * A JavaScript caller can supply extra arguments despite the TypeScript signature.
 * Reject any extra policy before accessing the original link or batch.
 *
 * @param argumentCount Number of arguments received by the public reader.
 * @throws InvalidEnrollmentError when the call is ambiguous.
 */
function requireUnboundRead(argumentCount: number): void {
    if (argumentCount !== 1) {
        throw new InvalidEnrollmentError('Use a configured credential resource to check a profile.')
    }
}

/**
 * Inspect unclassified links or protect an existing pending registration.
 *
 * Generic reads preserve wire settings. Use an issuer-selected resource's
 * import operation to enforce trusted profile and key policy.
 */
export const enrollmentLinks = Object.freeze({
    /**
     * Read one device registration without assuming any trusted issuer settings.
     *
     * @param uri Original setup link containing a single device credential.
     * @returns The wire profile and normalized display identity for review.
     * @throws InvalidEnrollmentError for malformed data or an extra policy argument.
     */
    parse(uri: string): Enrollment {
        requireUnboundRead(arguments.length)
        measureLink(uri)
        return restore(uri)
    },

    /**
     * Validate an ordered collection and reject repeated display identities.
     *
     * Identity fields disallow NUL. A NUL separator therefore distinguishes
     * issuer and label unambiguously without storing any secret in the index.
     *
     * @param uris Nonempty set of complete setup links from a local source.
     * @returns A frozen array in input order after all checks have succeeded.
     * @throws InvalidEnrollmentError for extra arguments or an invalid batch.
     */
    parseBatch(uris: readonly string[]): readonly Enrollment[] {
        requireUnboundRead(arguments.length)
        const links = admitBatch(uris)
        const identities = new Set<string>()
        const registrations: Enrollment[] = []
        for (const link of links) {
            const registration = restore(link)
            const name = registration.accountName ?? registration.serviceId
            const identity = (registration.issuer ?? '') + '\0' + name
            if (identities.has(identity)) {
                throw new InvalidEnrollmentError('Duplicate display identity in enrollment batch.')
            }
            identities.add(identity)
            registrations.push(registration)
        }
        return Object.freeze(registrations)
    },

    encrypt,
})
