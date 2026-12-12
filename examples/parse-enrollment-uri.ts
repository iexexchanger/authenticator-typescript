import { Authenticator, TotpProfile } from '../src/index.js'

const module = Authenticator.totp(TotpProfile.compatible())
const uri = 'otpauth://totp/Example:demo?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=Example'
const parsed = module.import(uri)

if (parsed.issuer !== 'Example' || parsed.accountName !== 'demo') {
    throw new Error('Unexpected account identity.')
}
console.log('Imported a compatible registration using', parsed.profile.algorithm)
