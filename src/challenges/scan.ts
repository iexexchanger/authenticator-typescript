import { Credential } from '../enrollment/credential.js'
import { Enrollment } from '../enrollment/registration.js'
import { requireRequest } from '../internal/input.js'
import type { Position } from '../internal/positions.js'
import { matches, numericCode } from '../otp/calculator.js'
import { validateKey, type SharedSecret } from '../secrets/secret.js'
import { accepts, issue, type ScanContext, type ScanChallenge } from './scan-protocol.js'

/** Decimal strings preserve all significant and trailing digits displayed on the device. */
export interface Transfer extends ScanContext {
    readonly amount: string
    readonly asset: string
}

/** A payment authorizes one recipient and one exactly formatted amount. */
export interface Payment extends Transfer {
    readonly recipient: string
}
/** A withdrawal uses the second protocol version and an exact destination identifier. */
export interface Withdrawal extends Transfer {
    readonly destination: string
}
/** Replace one destination for the specified payout mechanism. */
export interface PayoutChange extends ScanContext {
    readonly type: 'IBAN' | 'WALLET'
    readonly destination: string
}
/** A feature change always targets the issuing service itself. */
export interface SecurityChange extends ScanContext {
    readonly action: 'ENABLE' | 'DISABLE'
    readonly feature: 'MFA' | 'PASSKEY'
}
/** Apply one allowed role transition for an identified user. */
export interface RoleChange extends ScanContext {
    readonly action: 'GRANT' | 'REVOKE'
    readonly role: 'AUDITOR' | 'EDITOR'
    readonly userId: string
}

/** Compare against the exact operation from trusted application state and the enrolled service ID. */
export interface ScanVerification {
    readonly secret: SharedSecret
    readonly originalPayload: string
    readonly expectedServiceId: string
    readonly response: string
    readonly unixSeconds: Position
}

type ScanProfile = { readonly kind: 'scan-v1' }

/** Issue and verify iEX Scan operations locally. No operation is executed or remembered by this class. */
export class Scan extends Credential<ScanProfile> {
    /** Bind the Scan profile to its 32-byte registration key policy. */
    constructor() {
        super({ kind: 'scan-v1' })
    }

    /**
     * Issue a credential bound to an exact ASCII service ID without an account label.
     *
     * @param serviceId One to 96 permitted ASCII characters without a prefix or whitespace.
     * @returns A registration with a fresh 32-byte key bound to the exact supplied ID.
     * @throws InvalidEnrollmentError for an invalid service identifier.
     */
    enroll(serviceId: string): Enrollment<ScanProfile> {
        return new Enrollment(this.profile, this.generateSecret(), null, serviceId, null)
    }

    /**
     * Create an IEX-SIGN-1 payment preserving the exact asset and amount.
     *
     * @param input Trusted service context, positive decimal amount, asset and recipient.
     * @returns A fresh operation. Retain the bytes even if the display formats the amount.
     * @throws InvalidInputError if the request is missing or is not an object.
     * @throws InvalidChallengeError if a payment field or the 1–120 second lifetime is invalid.
     */
    forPayment(input: Payment): ScanChallenge {
        requireRequest(input)
        return issue(input, 'PAY', input.amount, input.asset, input.recipient)
    }

    /**
     * Create an IEX-SIGN-2 withdrawal for the specified destination.
     *
     * @param input Trusted service context, amount string, asset and exact destination ID.
     * @returns A challenge with a new nonce, independent of previous withdrawals.
     * @throws InvalidInputError if the request is missing or is not an object.
     * @throws InvalidChallengeError for an unsupported transfer or lifetime.
     */
    forWithdrawal(input: Withdrawal): ScanChallenge {
        requireRequest(input)
        return issue(input, 'WITHDRAW', input.amount, input.asset, input.destination)
    }

    /**
     * Bind the SET action to a single IBAN or wallet destination.
     *
     * @param input Trusted context, payout mechanism and replacement destination.
     * @returns A challenge for this destination change only.
     * @throws InvalidInputError if the request is missing or is not an object.
     * @throws InvalidChallengeError for an invalid field or deadline.
     */
    forPayoutDestinationChange(input: PayoutChange): ScanChallenge {
        requireRequest(input)
        return issue(input, 'PAYOUT', 'SET', input.type, input.destination)
    }

    /**
     * Bind the feature change to the issuing service itself.
     *
     * @param input Issuing service, lifetime, action and selected MFA or passkey feature.
     * @returns A request whose target is the service ID supplied by the caller.
     * @throws InvalidInputError if the request is missing or is not an object.
     * @throws InvalidChallengeError for an invalid transition or deadline.
     */
    forSecurityChange(input: SecurityChange): ScanChallenge {
        requireRequest(input)
        return issue(input, 'SECURITY', input.action, input.feature, input.serviceId)
    }

    /**
     * Request one grant or revocation for an exact role and user identifier.
     *
     * @param input Trusted context, user identifier, role and transition direction.
     * @returns The exact operation bytes for the new role request.
     * @throws InvalidInputError if the request is missing or is not an object.
     * @throws InvalidChallengeError if IEX-SIGN-2 cannot represent the supplied operation.
     */
    forRoleChange(input: RoleChange): ScanChallenge {
        requireRequest(input)
        return issue(input, 'ADMIN', input.action, input.role, input.userId)
    }

    /**
     * Reject malformed, expired or unrelated responses. Atomically consume a success in the application.
     *
     * @param input Original operation, expected service, trusted time, key and submitted text.
     * @returns True only for an exact match with 1–120 seconds remaining before expiry.
     * @throws InvalidInputError if the request is missing or is not an object.
     * @throws InvalidSecretError for a key incompatible with the Scan profile.
     */
    verify(input: ScanVerification): boolean {
        requireRequest(input)
        const { secret, originalPayload, expectedServiceId, response, unixSeconds } = input
        validateKey(secret, this.profile)
        if (
            typeof response !== 'string' ||
            response.length !== 8 ||
            !accepts(originalPayload, expectedServiceId, unixSeconds)
        ) {
            return false
        }
        const expected = numericCode(secret, 'SHA256', Buffer.from(originalPayload, 'ascii'), 8)
        return matches(expected, response)
    }
}
