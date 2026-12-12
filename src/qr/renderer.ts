import { ScanChallenge } from '../challenges/scan-protocol.js'
import { EnrollmentUri } from '../enrollment/registration.js'
import { QrCapacityExceededError, QrRendererUnavailableError, QrRenderingError } from '../errors.js'

/** Only an enrollment link or an issued operation can be passed to the built-in renderer. */
export type QrPayload = EnrollmentUri | ScanChallenge

/** Trusted local plugin. The implementation receives sensitive data and must keep it on this host. */
export interface QrCodeRenderer {
    /**
     * Produce PNG bytes in memory. Reject failures without forwarding sensitive payloads.
     *
     * @param input Setup link or exact pending operation.
     * @returns In-memory PNG bytes requiring the same protection as the original payload.
     * @throws QrCapacityExceededError if the data exceeds one supported symbol.
     * @throws QrRendererUnavailableError when the built-in encoder is missing.
     * @throws QrRenderingError when local rendering fails.
     */
    renderPng(input: QrPayload): Promise<Uint8Array>
}

/** Load the optional encoder on demand so verifier-only consumers have no image dependency. */
async function encoder() {
    try {
        // The supported qrcode package exposes its Node API through CommonJS module.exports.
        const backend = await import('qrcode')
        return backend.default
    } catch {
        // Only diagnose installation on a failed import. A present encoder can fail during
        // initialization or while loading its own dependencies, before it receives any data.
        try {
            import.meta.resolve('qrcode')
        } catch {
            throw new QrRendererUnavailableError(
                'Install the optional qrcode package to render local PNG images.',
            )
        }
        throw new QrRenderingError('The local QR encoder could not be initialized.')
    }
}

/** Render one byte-mode symbol with four modules of quiet zone and error correction level M. */
export const localRenderer: QrCodeRenderer = Object.freeze({
    /** Reject overflow before loading the encoder. Never truncate or split a registration. */
    async renderPng(input: QrPayload): Promise<Uint8Array> {
        if (!(input instanceof EnrollmentUri) && !(input instanceof ScanChallenge)) {
            throw new QrRenderingError('Expected an enrollment URI or a Scan challenge.')
        }
        const text = input instanceof ScanChallenge ? input.revealPayload() : input.reveal()
        if (Buffer.byteLength(text) > 2331) {
            throw new QrCapacityExceededError('The payload cannot fit in a single QR code.')
        }
        const qr = await encoder()
        try {
            return await qr.toBuffer([{ mode: 'byte', data: Buffer.from(text) }], {
                type: 'png',
                errorCorrectionLevel: 'M',
                margin: 4,
                scale: 6,
            })
        } catch {
            throw new QrRenderingError('Local QR rendering failed.')
        }
    },
})
