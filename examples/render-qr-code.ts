import { Authenticator } from '../src/index.js'

const auth = new Authenticator()
const pending = auth.totp.enroll({
    issuer: 'Example',
    accountName: 'demo@example.test',
})

/*
 * The optional local renderer reads the protected URI directly. Deliver its
 * bytes only to the authenticated setup screen with caching disabled. A copy
 * of this image contains the entire device key.
 */
const png = await auth.qr.renderPng(pending.uri)
const signature = Buffer.from('89504e470d0a1a0a', 'hex')

if (!signature.equals(png.subarray(0, signature.length))) {
    throw new Error('The local renderer returned an unexpected image format.')
}

console.log('Rendered the setup QR in memory.')
