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

const account = { issuer: 'Café Test', accountName: 'demo+test@example.test' }

/** Decode the actual raster with a different implementation and compare the raw QR byte segment. */
async function verifyPng(payload: QrPayload, expected: string) {
    const bytes = await Authenticator.qr().renderPng(payload)
    const png = PNG.sync.read(Buffer.from(bytes))
    assert.equal(png.height, png.width)
    const rgba = new Uint8ClampedArray(png.data)
    const decoded = qrDecoder.default(rgba, png.width, png.height, { inversionAttempts: 'dontInvert' })
    assert.ok(decoded)
    assert.ok(Buffer.from(decoded.binaryData).equals(Buffer.from(expected, 'utf8')))
}

const modules = [
    Authenticator.totp(),
    Authenticator.totp(TotpProfile.compatible()),
    Authenticator.totp(TotpProfile.custom({ algorithm: 'SHA512', digits: 7, periodSeconds: 45 })),
    Authenticator.hotp(),
    Authenticator.mixedCodes(),
    Authenticator.letterCodes(),
    Authenticator.ocra(),
]
for (const [index, module] of modules.entries()) {
    test(`PNG round trip for ${module.profile.kind} registration ${index + 1}`, async () => {
        const uri = module.enroll(account).uri
        await verifyPng(uri, uri.reveal())
    })
}

test('Scan registration and operation encode different original bytes', async () => {
    const scan = Authenticator.scan()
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
    const key = Authenticator.secrets().fromBytes(new Uint8Array(1024).fill(120))
    const base = 'otpauth://totp/' + '!'.repeat(80) + ':'
    const suffix = '?secret=' + key.revealBase32()
    const atLimit = Authenticator.enrollmentUris().parse(base + 'a'.repeat(146) + suffix).uri
    assert.equal(atLimit.reveal().length, 2331)
    await verifyPng(atLimit, atLimit.reveal())
    const tooLarge = Authenticator.enrollmentUris().parse(base + 'a'.repeat(147) + suffix).uri
    assert.equal(tooLarge.reveal().length, 2332)
    await assert.rejects(Authenticator.qr().renderPng(tooLarge), QrCapacityExceededError)
})

test('an encoding failure does not retain the underlying error or affect later renders', async (context) => {
    const encoder = await import('qrcode')
    const uri = Authenticator.scan().enroll('image-test').uri
    const renderer = Authenticator.qr()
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
    const input = Authenticator.scan().enroll('demo').uri
    const renderer: QrCodeRenderer = {
        async renderPng(payload) {
            assert.equal(payload, input)
            return Authenticator.qr().renderPng(payload)
        },
    }
    const selected = Authenticator.qr(renderer)
    assert.equal(selected, renderer)
    assert.notEqual(selected, Authenticator.qr())
    const plain = await Authenticator.qr().renderPng(input)
    const custom = await selected.renderPng(input)
    assert.ok(Buffer.from(custom).equals(plain), 'The custom renderer changed the image bytes.')
})
