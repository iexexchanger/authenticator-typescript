import { Authenticator } from '../src/index.js'

const auth = new Authenticator()
const pending = auth.totp.enroll({
    issuer: 'Example',
    accountName: 'demo@example.test',
})

/*
 * Supply trusted server time when issuing a real registration. Keep the same
 * pending credential for the first device proof and require that proof before
 * the exclusive deadline. Successful confirmation closes the pending record.
 */
const issuedAt = 1_700_000_000n
const packet = await auth.enrollment.encrypt(pending, issuedAt)

if (packet.expiresAt !== issuedAt + 300n) {
    throw new Error('Unexpected confirmation deadline.')
}

/*
 * Show the QR image in the protected setup screen. Deliver the unlock key
 * over a different authenticated channel. Together they can recover the
 * credential even after the deadline, so this example prints neither.
 */
const png = await auth.qr.renderPng(packet.qr)
const unlockKey = packet.unlockKey()
const signature = Buffer.from('89504e470d0a1a0a', 'hex')

if (!signature.equals(png.subarray(0, signature.length)) || unlockKey.length !== 43) {
    throw new Error('Unexpected encrypted enrollment format.')
}

console.log('Prepared a five-minute encrypted enrollment and a separate unlock key.')
