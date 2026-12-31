import { Authenticator } from '../src/index.js'

const auth = new Authenticator()

/*
 * Use the public withdrawal in row 1 of tests/fixtures/actions.tsv.
 * The pending record supplies the exact issued payload. The trusted
 * enrollment supplies the service ID independently of the submitted answer.
 */
const submission = {
    secret: auth.secrets.fromBytes(Buffer.from('12345678901234567890123456789012', 'ascii')),
    originalPayload: 'IEX-SIGN-2|demo|WITHDRAW|45.12|USD|A-24|0123456789abcdef0123456789abcdef|160',
    expectedServiceId: 'demo',
    response: '53558314',
}

const matches = auth.scan.verify({ ...submission, unixSeconds: 159n })

if (!matches) {
    throw new Error('The reference withdrawal did not match before expiry.')
}

/*
 * A service checks once at trusted current time and consumes a successful
 * pending operation atomically. This separate check demonstrates that the
 * deadline itself falls outside the acceptance window.
 */
const atDeadline = auth.scan.verify({ ...submission, unixSeconds: 160n })

if (atDeadline) {
    throw new Error('The Scan response matched at its exclusive deadline.')
}

console.log('The reference withdrawal matched before expiry and failed at its deadline.')
