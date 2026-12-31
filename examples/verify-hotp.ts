import { Authenticator } from '../src/index.js'

const auth = new Authenticator()

/*
 * The RFC 4226 sample device is two events ahead of the service. Searching
 * positions 3, 4 and 5 handles that gap. Keep the submitted value as text
 * and use bigint throughout the counter's lifetime.
 */
const secret = auth.secrets.fromBytes(Buffer.from('12345678901234567890', 'ascii'))
const expectedCounter = 3n
const code = '254676'

const match = auth.hotp.verify({ secret, code, expectedCounter, lookAhead: 2 })

if (match === null || match.matchedCounter !== 5n || match.nextCounter !== 6n) {
    throw new Error('Unexpected counter transition for the RFC 4226 sample.')
}

/*
 * A service can commit 6 only if the device still expects 3. A failed
 * conditional update means this request cannot authorize the sign-in.
 * The next example call simulates a read after a successful commit.
 */
const repeated = auth.hotp.verify({ secret, code, expectedCounter: match.nextCounter })

if (repeated !== null) {
    throw new Error('The previous code matched the next reference position.')
}

console.log('HOTP matched at 5 and proposed 6 as the next counter.')
