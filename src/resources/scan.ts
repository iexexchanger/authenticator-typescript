import { Credential, issueService } from '../enrollment/credential.js'
import type { Enrollment } from '../enrollment/registration.js'
import { requireRequest } from '../internal/input.js'
import { numericCode } from '../internal/otp/calculator.js'
import { matches, submittedToken } from '../internal/otp/matching.js'
import type { Position } from '../internal/positions.js'
import { accepts, issue, type ScanContext, type ScanChallenge } from '../internal/scan-protocol.js'
import { validateKey, type SharedSecret } from '../secrets/secret.js'

/**
 * Preserve the positive decimal amount exactly as it was approved, including trailing
 * zeroes. The asset is a two-to-twelve-character uppercase ASCII symbol. Formatting
 * either field after issuance changes the bytes used to verify the response.
 */
export interface Transfer extends ScanContext {
    readonly amount: string
    readonly asset: string
}

/**
 * Request an IEX-SIGN-1 payment to one identified recipient. Resolve the recipient
 * in the application before issuing the challenge and keep that association intact.
 */
export interface Payment extends Transfer {
    readonly recipient: string
}

/**
 * Request an IEX-SIGN-2 withdrawal to one destination. The destination identifier
 * participates in the operation bytes independently of the asset and amount.
 */
export interface Withdrawal extends Transfer {
    readonly destination: string
}

/**
 * Request a replacement destination for one payout mechanism. The protocol uses
 * the SET verb and retains the exact destination spelling chosen by the issuer.
 */
export interface PayoutChange extends ScanContext {
    readonly type: 'IBAN' | 'WALLET'
    readonly destination: string
}

/**
 * Enable or disable a single feature on the issuing service. The protocol derives
 * the target from serviceId so the action cannot refer to a second service.
 */
export interface SecurityChange extends ScanContext {
    readonly action: 'ENABLE' | 'DISABLE'
    readonly feature: 'MFA' | 'PASSKEY'
}

/**
 * Request one role transition for an identified user. Verify the initiating user's
 * permission and the affected account in application state before applying a change.
 */
export interface RoleChange extends ScanContext {
    readonly action: 'GRANT' | 'REVOKE'
    readonly role: 'AUDITOR' | 'EDITOR'
    readonly userId: string
}

/**
 * Load the original payload from the pending operation and the service ID from
 * the enrolled credential. Only the response comes from the user attempting
 * confirmation. Supply a trusted clock sample to check the exclusive deadline.
 */
export interface ScanVerification {
    readonly secret: SharedSecret
    readonly originalPayload: string
    readonly expectedServiceId: string
    readonly response: string
    readonly unixSeconds: Position
}

/**
 * The enrollment profile stays the same across operation versions. Its discriminator
 * selects service-based identity and the exact 32-byte key policy for Scan.
 */
type ScanProfile = { readonly kind: 'scan-v1' }

/**
 * Issue and verify iEX Scan operations locally. Each builder selects the wire action
 * and maps named business fields to the protocol. Keep the result associated with
 * the authenticated account until the operation is consumed or expires.
 */
export class Scan extends Credential<ScanProfile> {
    /**
     * Use one fixed enrollment profile for the supported operation formats.
     * The specific action determines the wire version during challenge issuance.
     */
    constructor() {
        super({ kind: 'scan-v1' })
    }

    /**
     * Issue a credential identified by an exact ASCII service ID. A search domain
     * is optional display metadata and never substitutes for the enrolled service.
     *
     * @param serviceId One to 96 permitted ASCII characters without a prefix or whitespace.
     * @param searchDomain Optional hostname used for device-local credential search.
     * @returns A registration with a fresh 32-byte key bound to the exact supplied ID.
     * @throws InvalidEnrollmentError for an invalid service identifier or search domain.
     * @throws CodeGenerationError if fresh key material cannot be issued.
     */
    enroll(serviceId: string, searchDomain?: string): Enrollment<ScanProfile> {
        return issueService(this.profile, serviceId, searchDomain)
    }

    /**
     * Create an IEX-SIGN-1 payment preserving the exact asset and amount.
     * Retain the payload even when the user interface formats the displayed amount.
     *
     * @param input Trusted service context, positive decimal amount, asset and recipient.
     * @returns A fresh payment challenge with its own nonce and deadline.
     * @throws InvalidInputError if the request is missing or is not an object.
     * @throws InvalidChallengeError if a payment field or the 1–120 second lifetime is invalid.
     * @throws CodeGenerationError if a fresh nonce cannot be issued.
     */
    forPayment(input: Payment): ScanChallenge {
        requireRequest(input)
        return issue(input, {
            action: 'PAY',
            value: input.amount,
            unit: input.asset,
            target: input.recipient,
        })
    }

    /**
     * Create an IEX-SIGN-2 withdrawal for the specified destination. The distinct
     * action and wire version separate the request from a similarly formatted payment.
     *
     * @param input Trusted service context, amount string, asset and exact destination ID.
     * @returns A challenge with a new nonce, independent of previous withdrawals.
     * @throws InvalidInputError if the request is missing or is not an object.
     * @throws InvalidChallengeError for an unsupported transfer or lifetime.
     * @throws CodeGenerationError if a fresh nonce cannot be issued.
     */
    forWithdrawal(input: Withdrawal): ScanChallenge {
        requireRequest(input)
        return issue(input, {
            action: 'WITHDRAW',
            value: input.amount,
            unit: input.asset,
            target: input.destination,
        })
    }

    /**
     * Bind the SET action to a specific IBAN or wallet destination. Keep the
     * candidate destination with the pending request until the host accepts it.
     *
     * @param input Trusted context, payout mechanism and replacement destination.
     * @returns A challenge for this destination change only.
     * @throws InvalidInputError if the request is missing or is not an object.
     * @throws InvalidChallengeError for an invalid field or deadline.
     * @throws CodeGenerationError if a fresh nonce cannot be issued.
     */
    forPayoutDestinationChange(input: PayoutChange): ScanChallenge {
        requireRequest(input)
        return issue(input, {
            action: 'PAYOUT',
            value: 'SET',
            unit: input.type,
            target: input.destination,
        })
    }

    /**
     * Bind the feature change to the issuing service itself. The encoder captures
     * the service identifier once and uses it for both service and target fields.
     *
     * @param input Issuing service, lifetime, action and selected MFA or passkey feature.
     * @returns A request whose target is the service ID supplied by the caller.
     * @throws InvalidInputError if the request is missing or is not an object.
     * @throws InvalidChallengeError for an invalid transition or deadline.
     * @throws CodeGenerationError if a fresh nonce cannot be issued.
     */
    forSecurityChange(input: SecurityChange): ScanChallenge {
        requireRequest(input)
        return issue(input, {
            action: 'SECURITY',
            value: input.action,
            unit: input.feature,
        })
    }

    /**
     * Request one grant or revocation for an exact role and user identifier.
     * The issuing service remains responsible for permission checks and execution.
     *
     * @param input Trusted context, user identifier, role and transition direction.
     * @returns The exact operation bytes for the new role request.
     * @throws InvalidInputError if the request is missing or is not an object.
     * @throws InvalidChallengeError if IEX-SIGN-2 cannot represent the supplied operation.
     * @throws CodeGenerationError if a fresh nonce cannot be issued.
     */
    forRoleChange(input: RoleChange): ScanChallenge {
        requireRequest(input)
        return issue(input, {
            action: 'ADMIN',
            value: input.action,
            unit: input.role,
            target: input.userId,
        })
    }

    /**
     * Reject malformed, expired or unrelated responses before comparing the original
     * operation bytes. The host must consume a successful challenge atomically with
     * the authorized operation. A repeated comparison cannot detect prior acceptance.
     *
     * @param input Original operation, expected service, trusted time, key and submitted text.
     * @returns True only for an exact match with 1–120 seconds remaining before expiry.
     * @throws InvalidInputError if the request is missing or is not an object.
     * @throws InvalidSecretError for a key incompatible with the Scan profile.
     * @throws CodeGenerationError if the HMAC provider cannot compute the expected response.
     */
    verify(input: ScanVerification): boolean {
        requireRequest(input)
        const { secret, originalPayload, expectedServiceId, response, unixSeconds } = input
        validateKey(secret, this.profile)
        const token = submittedToken(response, 8)
        if (token === null) {
            return false
        }
        if (!accepts(originalPayload, expectedServiceId, unixSeconds)) {
            return false
        }

        const message = Buffer.from(originalPayload, 'ascii')
        const expected = numericCode(secret, 'SHA256', message, 8)
        return matches(expected, token)
    }
}
