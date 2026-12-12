import { Authenticator } from '../src/index.js'

const registration = Authenticator.totp().enroll({ issuer: 'Example', accountName: 'demo@example.test' })
const png = await Authenticator.qr().renderPng(registration.uri)
if (png.byteLength === 0) {
    throw new Error('The local renderer did not return an image.')
}
// Deliver the image only to the intended user. This example does not write a file.
console.log('Enrollment PNG rendered in memory.')
