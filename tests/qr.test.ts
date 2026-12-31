import assert from 'node:assert/strict'
import { test } from 'node:test'
import { PNG } from 'pngjs'
import qrDecoder from 'jsqr'
import {
    Authenticator,
    TotpProfile,
    QrCapacityExceededError,
    QrRenderingError,
    type QrPayload,
    type QrCodeRenderer,
} from '../src/index.js'

const auth = new Authenticator()

const account = { issuer: 'Café Test', accountName: 'demo+test@example.test' }

/**
 * Decode a real image with an independent implementation and compare payload bytes.
 *
 * @param payload Protected input produced by enrollment or operation issuance.
 * @param expected Exact serialized text that must reach a local scanner.
 */
async function verifyPng(payload: QrPayload, expected: string): Promise<void> {
    const bytes = await auth.qr.renderPng(payload)
    const png = PNG.sync.read(Buffer.from(bytes))
    assert.equal(png.height, png.width)
    const rgba = new Uint8ClampedArray(png.data)
    const decoded = qrDecoder.default(rgba, png.width, png.height, { inversionAttempts: 'dontInvert' })
    assert.ok(decoded)
    assert.ok(Buffer.from(decoded.binaryData).equals(Buffer.from(expected, 'utf8')))
}

const modules = [
    auth.totp,
    new Authenticator({ totp: TotpProfile.compatible() }).totp,
    new Authenticator({ totp: TotpProfile.custom({ algorithm: 'SHA512', digits: 7, periodSeconds: 45 }) })
        .totp,
    auth.hotp,
    auth.mixed,
    auth.letters,
    auth.ocra,
]
for (const [index, module] of modules.entries()) {
    test(`PNG round trip for ${module.profile.kind} registration ${index + 1}`, async () => {
        const uri = module.enroll(account).uri
        await verifyPng(uri, uri.reveal())
    })
}

test('Scan registration and operation encode different original bytes', async () => {
    const scan = auth.scan
    const uri = scan.enroll('demo').uri
    await verifyPng(uri, uri.reveal())
    const challenge = scan.forPayment({
        serviceId: 'demo',
        unixSeconds: 40,
        expiresAt: 160,
        amount: '45.1200',
        asset: 'USD',
        recipient: 'A-24',
    })
    await verifyPng(challenge, challenge.revealPayload())
})

test('exact capacity renders and a single additional byte rejects before encoding', async () => {
    const key = auth.secrets.fromBytes(new Uint8Array(1024).fill(120))
    const base = 'otpauth://totp/' + '!'.repeat(80) + ':'
    const suffix = '?secret=' + key.revealBase32()
    const atLimit = auth.enrollment.parse(base + 'a'.repeat(146) + suffix).uri
    assert.equal(atLimit.reveal().length, 2331)
    await verifyPng(atLimit, atLimit.reveal())
    const tooLarge = auth.enrollment.parse(base + 'a'.repeat(147) + suffix).uri
    assert.equal(tooLarge.reveal().length, 2332)
    await assert.rejects(auth.qr.renderPng(tooLarge), QrCapacityExceededError)
})

test('an encoding failure does not retain the underlying error or affect later renders', async (context) => {
    const encoder = await import('qrcode')
    const uri = auth.scan.enroll('image-test').uri
    const renderer = auth.qr
    context.mock.method(encoder.default, 'toBuffer', () => {
        throw new Error('synthetic encoding detail')
    })
    try {
        await assert.rejects(renderer.renderPng(uri), (error: unknown) => {
            assert.ok(error instanceof QrRenderingError)
            assert.ok(!error.message.includes('synthetic encoding detail'))
            assert.ok(error.cause === undefined)
            return true
        })
    } finally {
        context.mock.restoreAll()
    }
    assert.ok((await renderer.renderPng(uri)).byteLength > 0)
})

test('custom renderers do not change future selections', async () => {
    const input = auth.scan.enroll('demo').uri
    const renderer: QrCodeRenderer = {
        /**
         * Assert the renderer receives the original protected wrapper.
         * Forward it locally to compare both rendering paths byte for byte.
         */
        async renderPng(payload) {
            assert.equal(payload, input)
            return auth.qr.renderPng(payload)
        },
    }
    const selected = new Authenticator({ qrRenderer: renderer }).qr
    assert.equal(selected, renderer)
    assert.notEqual(selected, auth.qr)
    const plain = await auth.qr.renderPng(input)
    const custom = await selected.renderPng(input)
    assert.ok(Buffer.from(custom).equals(plain), 'The custom renderer changed the image bytes.')
})
