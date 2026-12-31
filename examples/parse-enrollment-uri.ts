import { Authenticator, TotpProfile } from '../src/index.js'

/*
 * Select a profile from trusted issuer settings before importing a known
 * registration. The public sample uses six digits, SHA-1 and 30 seconds.
 * Its encoded plus sign belongs to the account name.
 */
const auth = new Authenticator()
const storedProfile = TotpProfile.compatible()
const link = 'otpauth://totp/Example:demo%2Bprimary?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=Example'
const registration = auth.forProfile(storedProfile).import(link)

if (registration.issuer !== 'Example' || registration.accountName !== 'demo+primary') {
    throw new Error('The imported identity differs from the intended account.')
}

/*
 * For a mixed migration, parse the complete list before storing any entry.
 * The application checks each account binding and retrieves the live HOTP
 * counter independently of the starting position recorded in the URI.
 */
const counter = auth.hotp.enroll({
    issuer: 'Example',
    accountName: 'demo+counter',
    initialCounter: 3n,
})

const batch = auth.enrollment.parseBatch([link, counter.uri.reveal()])

if (batch.length !== 2 || batch[1]?.initialCounter !== 3n) {
    throw new Error('The batch did not preserve its counter registration.')
}

console.log('Imported a known TOTP profile and inspected a two-device batch.')
