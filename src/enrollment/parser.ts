import {
    InvalidEnrollmentError,
    InvalidCounterError,
    InvalidProfileError,
    InvalidSecretError,
} from '../errors.js'
import { copyProfile, sameSettings, type CredentialProfile } from '../profiles.js'
import { secrets } from '../secrets/secret.js'
import { maximumUriBytes } from './labels.js'
import { readFields } from './fields.js'
import { Enrollment, type EnrollmentFields } from './registration.js'

/** Enforce the input byte budget before splitting, percent decoding or NFC normalization. */
function checkedSize(uri: string): number {
    if (typeof uri !== 'string' || uri.length > maximumUriBytes) {
        throw new InvalidEnrollmentError('Expected a registration link of at most 8192 bytes.')
    }
    const bytes = Buffer.byteLength(uri)
    if (bytes > maximumUriBytes) {
        throw new InvalidEnrollmentError('Registration exceeds the UTF-8 byte limit.')
    }
    return bytes
}

/** Apply a trusted module's immutable settings rather than inferring a service policy from the label. */
export function parseRegistration<P extends CredentialProfile>(uri: string, expected: P): Enrollment<P>
export function parseRegistration(uri: string): Enrollment
export function parseRegistration(uri: string, expected?: CredentialProfile): Enrollment {
    checkedSize(uri)
    return decodeRegistration(uri, expected)
}

/** Parse a link whose UTF-8 size has already been checked individually or during batch admission. */
function decodeRegistration(uri: string, expected?: CredentialProfile): Enrollment {
    try {
        const fields = readFields(uri)
        if (expected !== undefined && !sameSettings(fields.profile, expected)) {
            throw new InvalidEnrollmentError('Registration does not match the selected profile.')
        }
        const secret = secrets.fromBase32(fields.encodedKey)
        return new Enrollment(
            expected ?? fields.profile,
            secret,
            fields.issuer,
            fields.label,
            fields.initialCounter,
        )
    } catch (error) {
        if (
            error instanceof InvalidCounterError ||
            error instanceof InvalidProfileError ||
            error instanceof InvalidSecretError
        ) {
            throw new InvalidEnrollmentError('Invalid registration parameters or key.')
        }
        throw error
    }
}

/**
 * Accept a declared wire profile by default or require exact agreement with a trusted profile.
 * A supplied profile narrows the result to its protocol. Only supported settings are copied.
 *
 * @param uri Original registration link of at most 8,192 UTF-8 bytes.
 * @param expectedProfile Trusted settings including the key policy when known.
 * @returns A validated registration. Confirm its identity before activation.
 * @throws InvalidEnrollmentError for a malformed or incompatible registration.
 * @throws InvalidProfileError for an inconsistent expected profile.
 */
function parse<P extends CredentialProfile>(
    uri: string,
    expectedProfile: P,
): Enrollment<EnrollmentFields[P['kind']]['profile']>
function parse(uri: string, expectedProfile?: CredentialProfile): Enrollment
function parse(uri: string, expectedProfile?: CredentialProfile): Enrollment {
    if (expectedProfile === undefined) {
        return parseRegistration(uri)
    }
    return parseRegistration(uri, copyProfile(expectedProfile))
}

/** Import unclassified registrations. Prefer a module's import method when the desired profile is known. */
export const enrollmentUris = Object.freeze({
    parse,

    /**
     * Validate at most 64 links and 256 KiB. Duplicate normalized accounts reject the entire batch.
     *
     * @param uris Nonempty, ordered list of complete setup links.
     * @returns All registrations in input order. Partial results never escape.
     * @throws InvalidEnrollmentError if any record, size or identity check fails.
     */
    parseBatch(uris: readonly string[]): readonly Enrollment[] {
        if (!Array.isArray(uris) || uris.length < 1 || uris.length > 64) {
            throw new InvalidEnrollmentError('Expected between 1 and 64 enrollment links.')
        }
        let remaining = 256 * 1024
        const links: string[] = []
        for (const uri of uris) {
            remaining -= checkedSize(uri)
            if (remaining < 0) {
                throw new InvalidEnrollmentError('Registration batch exceeds 256 KiB.')
            }
            links.push(uri)
        }
        const seen = new Set<string>()
        const entries: Enrollment[] = []
        for (const uri of links) {
            const registration = decodeRegistration(uri)
            // Neither normalized identity component permits a NUL byte.
            const identity =
                (registration.issuer ?? '') + '\0' + (registration.accountName ?? registration.serviceId)
            if (seen.has(identity)) {
                throw new InvalidEnrollmentError('Duplicate registration in batch.')
            }
            seen.add(identity)
            entries.push(registration)
        }
        return Object.freeze(entries)
    },
})
