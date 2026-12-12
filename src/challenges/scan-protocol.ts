import { InvalidChallengeError } from '../errors.js'
import { isIdentifier } from '../internal/identifier.js'
import { position, type Position } from '../internal/positions.js'
import { Redacted } from '../internal/sensitive.js'
import { freshBytes } from '../secrets/secret.js'

/** Seconds come from the issuing service. The deadline is exclusive and at most 120 seconds away. */
export interface ScanContext {
    readonly serviceId: string
    readonly unixSeconds: Position
    readonly expiresAt: Position
}

/** Exact authenticated operation bytes. A successful comparison does not execute the operation. */
export class ScanChallenge extends Redacted {
    readonly #payload: string

    /** Capture the original spelling, including amount precision and nonce. */
    constructor(payload: string) {
        super()
        this.#payload = payload
        Object.freeze(this)
    }

    /** Disclose the original ASCII text for local rendering or protected storage. */
    revealPayload(): string {
        return this.#payload
    }
}

type Action = 'PAY' | 'WITHDRAW' | 'PAYOUT' | 'SECURITY' | 'ADMIN'
const maximumBytes = 384

/** The wire version is determined by the operation for both issuance and verification. */
function versionFor(action: string): 'IEX-SIGN-1' | 'IEX-SIGN-2' {
    return action === 'PAY' ? 'IEX-SIGN-1' : 'IEX-SIGN-2'
}

/** One validation path for newly issued operations and original payloads supplied for comparison. */
function validOperation(
    version: string,
    service: string,
    action: string,
    value: string,
    unit: string,
    target: string,
): boolean {
    if (
        !isIdentifier(service) ||
        !isIdentifier(target) ||
        typeof value !== 'string' ||
        typeof unit !== 'string'
    ) {
        return false
    }
    if (version !== versionFor(action)) {
        return false
    }
    switch (action) {
        case 'PAY':
        case 'WITHDRAW':
            return (
                /^[A-Z]{2,12}$/.test(unit) &&
                /^(?:0|[1-9][0-9]{0,17})(?:\.[0-9]{1,18})?$/.test(value) &&
                /[1-9]/.test(value)
            )
        case 'PAYOUT':
            return value === 'SET' && (unit === 'IBAN' || unit === 'WALLET')
        case 'SECURITY':
            return (
                service === target &&
                (value === 'ENABLE' || value === 'DISABLE') &&
                (unit === 'MFA' || unit === 'PASSKEY')
            )
        case 'ADMIN':
            return (value === 'GRANT' || value === 'REVOKE') && (unit === 'AUDITOR' || unit === 'EDITOR')
        default:
            return false
    }
}

/** Validate expiry with exact integer arithmetic, including values beyond the JS safe number range. */
function validLifetime(unixSeconds: Position, expiresAt: bigint): boolean {
    const now = position(unixSeconds)
    return now !== null && expiresAt > now && expiresAt - now <= 120n
}

/** Generate a fresh nonce only after validating every field that the device will display. */
export function issue(
    context: ScanContext,
    action: Action,
    value: string,
    unit: string,
    target: string,
): ScanChallenge {
    const { serviceId, unixSeconds } = context
    const expiresAt = position(context.expiresAt)
    if (expiresAt === null || !validLifetime(unixSeconds, expiresAt)) {
        throw new InvalidChallengeError('Scan lifetime must be 1 to 120 whole seconds.')
    }
    const version = versionFor(action)
    if (!validOperation(version, serviceId, action, value, unit, target)) {
        throw new InvalidChallengeError('Invalid Scan operation fields.')
    }
    const nonce = freshBytes(16).toString('hex')
    const payload = [version, serviceId, action, value, unit, target, nonce, expiresAt].join('|')
    if (payload.length > maximumBytes) {
        throw new InvalidChallengeError('Scan payload exceeds the size limit.')
    }
    return new ScanChallenge(payload)
}

/** Parse the stored bytes without reconstructing them. Validate the actual service, version and deadline. */
export function accepts(payload: string, expectedServiceId: string, unixSeconds: Position): boolean {
    if (typeof payload !== 'string' || payload.length > maximumBytes) {
        return false
    }
    const fields = payload.split('|')
    if (fields.length !== 8) {
        return false
    }
    const [version, service, action, value, unit, target, nonce, expiry] = fields
    if (!version || !service || !action || !value || !unit || !target || !nonce || !expiry) {
        return false
    }
    if (service !== expectedServiceId || !/^[a-f0-9]{32}$/.test(nonce)) {
        return false
    }
    if (!/^[1-9][0-9]{0,18}$/.test(expiry)) {
        return false
    }
    const deadline = position(BigInt(expiry))
    if (deadline === null || !validLifetime(unixSeconds, deadline)) {
        return false
    }
    return validOperation(version, service, action, value, unit, target)
}
