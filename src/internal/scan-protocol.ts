import { InvalidChallengeError } from '../errors.js'
import { freshBytes } from '../secrets/secret.js'
import { isIdentifier } from './identifier.js'
import { position, type Position } from './positions.js'
import { Redacted } from './sensitive.js'

/**
 * Bind a new challenge to the enrolled service and a trusted issue time.
 * The absolute deadline is exclusive. It must be one through 120 seconds after
 * the issue time, and both timestamps must be exact Unix seconds.
 */
export interface ScanContext {
    readonly serviceId: string
    readonly unixSeconds: Position
    readonly expiresAt: Position
}

/**
 * Hold the original operation privately so ordinary inspection cannot print
 * payment details or the nonce. The issuing application must associate these
 * exact bytes with the intended account and consume a successful response once.
 */
export class ScanChallenge extends Redacted {
    readonly #payload: string

    /**
     * Capture the validated wire text after generating a fresh nonce. Reformatting
     * a decimal or changing identifier case would alter the signed message.
     *
     * @param payload Complete eight-field operation in its canonical ASCII spelling.
     */
    constructor(payload: string) {
        super()
        this.#payload = payload
        Object.freeze(this)
    }

    /**
     * Disclose the complete operation for trusted local rendering or protected storage.
     * Retain this value for verification even if the display formats fields differently.
     *
     * @returns Original text including the issued nonce and exclusive deadline.
     */
    revealPayload(): string {
        return this.#payload
    }
}

/**
 * Map public business fields into their positions on the wire. A feature change
 * always targets its own service, so it cannot accept an independently supplied target.
 */
type OutgoingOperation = {
    readonly value: string
    readonly unit: string
} & (
    | { readonly action: 'PAY' | 'WITHDRAW' | 'PAYOUT' | 'ADMIN'; readonly target: string }
    | { readonly action: 'SECURITY' }
)

/**
 * Validate the operation fields identically during issuance and verification.
 * Parsed strings stay untrusted until the version, action and identifier grammar
 * agree. No amount is converted to a floating-point number.
 */
interface OperationFields {
    readonly version: string
    readonly service: string
    readonly action: string
    readonly value: string
    readonly unit: string
    readonly target: string
}

const maximumBytes = 384
const maximumLifetime = 120n
const amountPattern = /^(?:0|[1-9][0-9]{0,17})(?:\.[0-9]{1,18})?$/

/**
 * Select the protocol version by operation, independently of user input.
 * The payment wire format remains distinct from each of the other four operations.
 *
 * @param action Business action supplied by the issuing resource or parsed from a stored payload.
 * @returns The version required by this action. Unknown actions fail the operation grammar below.
 */
function versionFor(action: string): 'IEX-SIGN-1' | 'IEX-SIGN-2' {
    return action === 'PAY' ? 'IEX-SIGN-1' : 'IEX-SIGN-2'
}

/**
 * Check each field against the action that determines its meaning on the device.
 * Transfer text must represent a strictly positive value with up to 18 decimal
 * places. Other operations use exact, case-sensitive verbs and enumerations.
 *
 * @param fields Original six operation fields before the nonce and expiry.
 * @returns True only if the complete combination is recognized.
 */
function validOperation(fields: OperationFields): boolean {
    const { version, service, action, value, unit, target } = fields
    if (!isIdentifier(service) || !isIdentifier(target)) {
        return false
    }
    if (typeof value !== 'string' || typeof unit !== 'string' || version !== versionFor(action)) {
        return false
    }

    switch (action) {
        case 'PAY':
        case 'WITHDRAW':
            return /^[A-Z]{2,12}$/.test(unit) && amountPattern.test(value) && /[1-9]/.test(value)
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

/**
 * Compare absolute seconds as exact integers even when a deadline exceeds 2^53.
 * Reuse the same exclusive boundary when a challenge is issued and later checked.
 *
 * @param unixSeconds Trusted clock sample from the host.
 * @param expiresAt Deadline already checked against the supported integer range.
 * @returns True when the remaining lifetime is one through 120 whole seconds.
 */
function validLifetime(unixSeconds: Position, expiresAt: bigint): boolean {
    const now = position(unixSeconds)
    return now !== null && expiresAt > now && expiresAt - now <= maximumLifetime
}

/**
 * Encode the approved action after checking all fields that will be displayed.
 * A feature change uses the same captured service ID twice. Each successful
 * issuance adds a fresh 16-byte nonce encoded as 32 lowercase hexadecimal digits.
 *
 * @param context Issuer identity, clock sample and requested deadline.
 * @param operation Named values already mapped to the operation's wire positions.
 * @returns A protected challenge for the exact issued operation.
 * @throws InvalidChallengeError for an invalid operation, lifetime or encoded size.
 * @throws CodeGenerationError if the random source cannot issue a nonce.
 */
export function issue(context: ScanContext, operation: OutgoingOperation): ScanChallenge {
    const { serviceId: service, unixSeconds } = context
    const expiresAt = position(context.expiresAt)
    if (expiresAt === null || !validLifetime(unixSeconds, expiresAt)) {
        throw new InvalidChallengeError('Scan lifetime must be 1 to 120 whole seconds.')
    }

    const { action, value, unit } = operation
    const target = operation.action === 'SECURITY' ? service : operation.target
    const version = versionFor(action)
    if (!validOperation({ version, service, action, value, unit, target })) {
        throw new InvalidChallengeError('Invalid Scan operation fields.')
    }

    const nonce = freshBytes(16).toString('hex')
    const payload = [version, service, action, value, unit, target, nonce, expiresAt].join('|')
    if (payload.length > maximumBytes) {
        throw new InvalidChallengeError('Scan payload exceeds the size limit.')
    }

    return new ScanChallenge(payload)
}

/**
 * Validate a stored operation without rebuilding the message. The grammar permits
 * ASCII only, and the size check bounds work before splitting or parsing the deadline.
 * Verification still compares the response against the complete original bytes.
 *
 * @param payload Original issued text retrieved from protected application state.
 * @param expectedServiceId Trusted identifier from the enrolled credential.
 * @param unixSeconds Current server time used to enforce the exclusive deadline.
 * @returns False for malformed, expired or unrelated operation data.
 */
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

    return validOperation({ version, service, action, value, unit, target })
}
