import assert from 'node:assert/strict'
import {
    Authenticator,
    CodeGenerationError,
    TotpProfile,
    type AuthenticatorOptions,
    QrRendererUnavailableError,
    type TimeBasedCodeVerifier,
    type TimedVerification,
    type Payment,
    type QrPayload,
    type SensitiveText,
    type CounterMatch,
} from '@iexexchanger/authenticator'

/**
 * Keep these negative checks in a separately compiled application.
 * They catch changes in emitted declarations even if source-level tests
 * still infer the correct types through private workspace imports.
 */
type RequireTrue<Condition extends true> = Condition
export type NumericTokensAreRejected = RequireTrue<number extends TimedVerification['code'] ? false : true>
export type AmountsStayExact = RequireTrue<number extends Payment['amount'] ? false : true>
export type TokenIsNotAnImage = RequireTrue<SensitiveText extends QrPayload ? false : true>
export type CountersStayExact = RequireTrue<CounterMatch['nextCounter'] extends bigint ? true : false>

const options: AuthenticatorOptions = { totp: TotpProfile.iex() }
const auth = new Authenticator(options)
const registration = auth.totp.enroll({ issuer: 'Test', accountName: 'demo', searchDomain: 'shop.مثال' })
assert.equal(registration.searchDomain, 'shop.xn--mgbh0fb')

/*
 * Trusted profiles should narrow the imported identity and moving factor.
 * A type union including null on a required field would force callers to
 * guess the protocol again after dispatch.
 */
assert.equal(auth.enrollment.parse(registration.uri.reveal()).profile.kind, 'totp')
const parsed = auth.forProfile(auth.totp.profile).import(registration.uri.reveal())
const period: number = parsed.profile.periodSeconds
const accountName: string = parsed.accountName
const hotp = auth.forProfile({ kind: 'hotp', digits: 6 })
const counterRegistration = hotp.enroll({ issuer: 'Test', accountName, initialCounter: 12n })
const counter: bigint = hotp.import(counterRegistration.uri.reveal()).initialCounter
const scan = auth.scan
const scanRegistration = scan.enroll('demo')
const serviceId: string = auth.forProfile(scan.profile).import(scanRegistration.uri.reveal()).serviceId
const noCounter: null = scanRegistration.initialCounter
const noService: null = registration.serviceId
assert.equal(period, 30)
assert.equal(accountName, 'demo')
assert.equal(counter, 12n)
assert.equal(serviceId, 'demo')
assert.equal(noCounter, null)
assert.equal(noService, null)

/*
 * Each optional backend must fail only when requested. Reuse the original
 * credential through the narrow verifier to prove that a failed extension
 * did not change subsequent OTP calculations or trigger a fallback.
 */
const verifier: TimeBasedCodeVerifier = auth.totp
const input = { secret: registration.secret, unixSeconds: 59 }
const code = auth.totp.generate(input).code.reveal()
const mixedKind: 'mixed-v1' = auth.mixed.profile.kind
assert.equal(mixedKind, 'mixed-v1')
await assert.rejects(auth.qr.renderPng(registration.uri), QrRendererUnavailableError)
await assert.rejects(auth.enrollment.encrypt(registration, 1), CodeGenerationError)
assert.equal(verifier.verify({ ...input, code })?.matchedStep, 1n)
await assert.rejects(import('@iexexchanger/authenticator' + '/dist/profiles.js'), {
    code: 'ERR_PACKAGE_PATH_NOT_EXPORTED',
})
