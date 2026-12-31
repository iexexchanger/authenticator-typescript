import { EnrollmentUri } from '../enrollment/registration.js'
import { QrCapacityExceededError, QrRendererUnavailableError, QrRenderingError } from '../errors.js'
import { ScanChallenge } from '../internal/scan-protocol.js'
import { maximumPayloadBytes } from './capacity.js'

/**
 * Values that carry complete, already serialized device instructions.
 *
 * A renderer preserves the issued bytes, including any decimal spelling,
 * nonce and expiry. It never rebuilds the operation from application data.
 */
export type QrPayload = EnrollmentUri | ScanChallenge

/**
 * Local extension point for an application-controlled image backend.
 *
 * The implementation can see the whole credential or operation. Select a
 * trusted provider that keeps payloads in memory and sanitizes its errors.
 */
export interface QrCodeRenderer {
    /**
     * Encode the exact payload as a single scannable PNG.
     *
     * @param input Protected registration, encrypted envelope or Scan challenge.
     * @returns Image bytes requiring the same protection as the original value.
     * @throws QrCapacityExceededError if the original text exceeds one symbol.
     * @throws QrRendererUnavailableError if the configured encoder is absent.
     * @throws QrRenderingError when local encoding fails.
     */
    renderPng(input: QrPayload): Promise<Uint8Array>
}

/**
 * Resolve the optional package before attempting to initialize its provider.
 *
 * A missing peer can be remedied by installing it. An installed package
 * that fails initialization needs a separate operational error.
 *
 * @returns The encoder's CommonJS export, loaded only by image consumers.
 * @throws QrRendererUnavailableError for a missing optional peer.
 * @throws QrRenderingError if a present backend cannot be initialized.
 */
async function loadEncoder() {
    try {
        import.meta.resolve('qrcode')
    } catch {
        throw new QrRendererUnavailableError('Install the optional qrcode package to render PNG images.')
    }
    try {
        const backend = await import('qrcode')
        return backend.default
    } catch {
        throw new QrRenderingError('The local QR encoder could not be initialized.')
    }
}

/**
 * Validate a protected payload before loading the optional image backend.
 *
 * @param input SDK-owned wrapper for an enrollment or pending operation.
 * @returns The complete original text after applying the UTF-8 capacity limit.
 * @throws QrRenderingError for unsupported input from untyped callers.
 * @throws QrCapacityExceededError when encoding would require multiple symbols.
 */
function readPayload(input: QrPayload): string {
    let text: string
    if (input instanceof EnrollmentUri) {
        text = input.reveal()
    } else if (input instanceof ScanChallenge) {
        text = input.revealPayload()
    } else {
        throw new QrRenderingError('Expected an enrollment URI or a Scan challenge.')
    }
    if (Buffer.byteLength(text) > maximumPayloadBytes) {
        throw new QrCapacityExceededError('The payload cannot fit in a single QR code.')
    }
    return text
}

/**
 * Render byte-mode symbols locally with medium error correction and a quiet zone.
 *
 * The encoder only receives the prepared payload. No temporary files or
 * network requests are involved in creating the image.
 */
export const localRenderer: QrCodeRenderer = Object.freeze({
    /**
     * Convert the original text to bytes only after the backend is available.
     *
     * @param input Complete protected enrollment or Scan payload.
     * @returns PNG bytes independent of the temporary input buffer.
     * @throws QrRenderingError for a validation, initialization or encoding failure.
     */
    async renderPng(input: QrPayload): Promise<Uint8Array> {
        const text = readPayload(input)
        const encoder = await loadEncoder()
        const payload = Buffer.from(text, 'utf8')
        try {
            return await encoder.toBuffer([{ mode: 'byte', data: payload }], {
                type: 'png',
                errorCorrectionLevel: 'M',
                margin: 4,
                scale: 6,
            })
        } catch {
            throw new QrRenderingError('Local QR rendering failed.')
        } finally {
            payload.fill(0)
        }
    },
})
