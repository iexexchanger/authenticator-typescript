import { Authenticator } from '../src/index.js'

const secret = Authenticator.secrets().fromBase32('GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ')
const valid = Authenticator.ocra().verify({ secret, question: '00000000', response: '237653' })

if (!valid) {
    throw new Error('The RFC 6287 reference answer did not match.')
}
console.log('OCRA reference answer matched.')
