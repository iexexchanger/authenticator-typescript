import { Authenticator } from '../src/index.js'

const codes = Authenticator.recoveryCodes().generate(10)
if (codes.length !== 10) {
    throw new Error('Unexpected recovery batch size.')
}
// Only a trusted presentation layer should call reveal() on individual values.
console.log('Recovery codes created', codes.length)
