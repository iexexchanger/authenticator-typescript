import { enrollmentLinks } from './enrollment/parser.js'
import { InvalidProfileError, QrRenderingError } from './errors.js'
import { isRequestObject } from './internal/input.js'
import {
    copyProfile,
    copyTotp,
    TotpProfile,
    type CodeWidth,
    type CredentialProfile,
    type TextProfile,
} from './profiles.js'
import { localRenderer, type QrCodeRenderer } from './qr/renderer.js'
import { Hotp } from './resources/hotp.js'
import { Ocra } from './resources/ocra.js'
import { Scan } from './resources/scan.js'
import { TimedCodes } from './resources/timed.js'
import { recoveryCodes } from './secrets/recovery.js'
import { secrets } from './secrets/secret.js'

/**
 * Issuance policy and the optional local image provider for one application.
 *
 * Defaults apply to the named resources. Keep the original profile of a registered
 * device together with its key and replay state, outside these reusable settings.
 */
export interface AuthenticatorOptions {
    readonly totp?: TotpProfile
    readonly hotpDigits?: CodeWidth
    readonly mixedLength?: CodeWidth
    readonly letterLength?: CodeWidth
    readonly qrRenderer?: QrCodeRenderer
}

/**
 * Connect each enrollment authority to the operations that make sense for that device.
 *
 * Selecting a counter profile exposes a counter input. A Scan profile exposes the
 * action builders. Indexing by kind preserves that distinction in consumer code.
 */
export interface CredentialResources {
    readonly totp: TimedCodes<TotpProfile>
    readonly hotp: Hotp
    readonly 'mixed-v1': TimedCodes<TextProfile<'mixed-v1'>>
    readonly 'letters-v1': TimedCodes<TextProfile<'letters-v1'>>
    readonly 'ocra-qn08': Ocra
    readonly 'scan-v1': Scan
}

const optionNames = new Set<keyof AuthenticatorOptions>([
    'totp',
    'hotpDigits',
    'mixedLength',
    'letterLength',
    'qrRenderer',
])

/**
 * Fail during configuration when JavaScript passes a misspelled or unrelated setting.
 *
 * A typo in an output width could silently issue registrations using a different
 * policy. Check names without reading any property values or repeating getters.
 *
 * @param options Candidate client settings from the application boundary.
 * @throws InvalidProfileError for malformed settings or unrecognized names.
 */
function validateOptions(options: AuthenticatorOptions): void {
    if (!isRequestObject(options)) {
        throw new InvalidProfileError('Expected an object with issuer settings.')
    }
    const names: ReadonlySet<string> = optionNames
    for (const name of Object.keys(options)) {
        if (!names.has(name)) {
            throw new InvalidProfileError('Unknown authenticator setting.')
        }
    }
}

/**
 * Create one immutable entry point for enrollment, verification and operation approval.
 *
 * Reuse the client or pass an individual verifier to a handler. No device key, clock
 * or acceptance state belongs to the client. The host must consume a successful match
 * in its own durable state before granting access.
 */
export class Authenticator {
    readonly totp: CredentialResources['totp']
    readonly hotp: Hotp
    readonly mixed: CredentialResources['mixed-v1']
    readonly letters: CredentialResources['letters-v1']
    readonly ocra = new Ocra()
    readonly scan = new Scan()
    readonly secrets = secrets
    readonly enrollment = enrollmentLinks
    readonly recovery = recoveryCodes
    readonly qr: QrCodeRenderer

    /**
     * Take a snapshot of the selected defaults and validate optional provider shape.
     *
     * Provider code for PNG rendering and encrypted setup loads only on demand.
     * A custom renderer receives complete setup or operation data and must be trusted.
     *
     * @param options Issuer defaults. Omit for strict iEX TOTP and six-digit HOTP.
     * @throws InvalidProfileError for malformed options or unsupported profiles.
     * @throws QrRenderingError if the selected renderer cannot produce PNG data.
     */
    constructor(options: AuthenticatorOptions = {}) {
        validateOptions(options)
        const {
            totp = TotpProfile.iex(),
            hotpDigits = 6,
            mixedLength = 8,
            letterLength = 8,
            qrRenderer = localRenderer,
        } = options
        if (typeof qrRenderer?.renderPng !== 'function') {
            throw new QrRenderingError('Expected a local renderer with a renderPng method.')
        }

        this.totp = new TimedCodes(copyTotp(totp))
        this.hotp = this.forProfile({ kind: 'hotp', digits: hotpDigits })
        this.mixed = this.forProfile({ kind: 'mixed-v1', length: mixedLength })
        this.letters = this.forProfile({ kind: 'letters-v1', length: letterLength })
        this.qr = qrRenderer
        Object.freeze(this)
    }

    /**
     * Select the resource for a trusted device record without changing the issuance defaults.
     *
     * The profile must come from authenticated application state. A setup link alone
     * cannot prove which issuer or key policy applies. Variable settings are copied
     * into an independent resource. Fixed challenge suites can reuse the client instance.
     *
     * @param profile Complete settings recorded when this credential was enabled.
     * @returns The exact module for that profile with no retained device or replay state.
     * @throws InvalidProfileError for an unknown protocol or inconsistent issuer settings.
     */
    forProfile<P extends CredentialProfile>(profile: P): CredentialResources[P['kind']]
    forProfile(profile: CredentialProfile): CredentialResources[CredentialProfile['kind']] {
        const policy = copyProfile(profile)
        switch (policy.kind) {
            case 'totp':
                return new TimedCodes(policy)
            case 'hotp':
                return new Hotp(policy.digits)
            case 'mixed-v1':
                return new TimedCodes({ kind: 'mixed-v1', length: policy.length })
            case 'letters-v1':
                return new TimedCodes({ kind: 'letters-v1', length: policy.length })
            case 'ocra-qn08':
                return this.ocra
            case 'scan-v1':
                return this.scan
        }
    }
}
