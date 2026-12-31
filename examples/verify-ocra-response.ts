import { Authenticator } from '../src/index.js'

const auth = new Authenticator()
const secret = auth.secrets.fromBytes(Buffer.from('12345678901234567890', 'ascii'))

/*
 * RFC 6287's QN08 example starts with eight zeroes. Preserve the original
 * question as a string with its pending operation and expiry. Converting
 * it to a number would lose seven required characters.
 */
const question = '00000000'
const response = '237653'
const matches = auth.ocra.verify({ secret, question, response })

if (!matches) {
    throw new Error('The RFC 6287 reference answer did not match.')
}

/*
 * The host checks the pending record's owner and deadline and consumes
 * the question atomically. No operation is executed in this example.
 */
console.log('The OCRA response matched the original eight-digit question.')
