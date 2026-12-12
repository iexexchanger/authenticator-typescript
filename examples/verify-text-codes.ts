import { Authenticator } from '../src/index.js'

const secret = Authenticator.secrets().fromBytes(Buffer.from('12345678901234567890123456789012'))
const input = { secret, unixSeconds: 0 }
const first = Authenticator.mixedCodes(6).verify({ ...input, code: 'WC8P33' })
const second = Authenticator.letterCodes(6).verify({ ...input, code: 'SZAIIP' })

if (!first || !second) {
    throw new Error('A reference text code did not match.')
}
console.log('Both case-sensitive text formats matched.')
