import { Authenticator, type SharedSecret, type TimeBasedCodeVerifier } from '../src/index.js'

/**
 * Pass a single verifier to a handler that checks a timed code.
 *
 * Both iEX samples use the first interval. The handler can check either
 * format without inferring a protocol from the submitted string.
 *
 * @param verifier Verifier selected from trusted enrollment settings.
 * @param secret Public 32-byte reference key for this sample.
 * @param code Six symbols copied exactly from the device display.
 * @throws Error if the sample does not match step zero.
 */
function checkFirstInterval(verifier: TimeBasedCodeVerifier, secret: SharedSecret, code: string): void {
    const match = verifier.verify({ secret, code, unixSeconds: 0n })

    if (match === null || match.matchedStep !== 0n) {
        throw new Error('An iEX text fixture did not match step zero.')
    }
}

/*
 * The first rows of the public text fixtures share a reference key. Real
 * devices receive independent keys and keep their original symbol width.
 */
const auth = new Authenticator({ mixedLength: 6, letterLength: 6 })
const secret = auth.secrets.fromBytes(Buffer.from('12345678901234567890123456789012', 'ascii'))

checkFirstInterval(auth.mixed, secret, 'WC8P33')
checkFirstInterval(auth.letters, secret, 'SZAIIP')

console.log('Both text profiles matched through the same verifier contract.')
