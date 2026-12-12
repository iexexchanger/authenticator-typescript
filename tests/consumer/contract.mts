import assert from 'node:assert/strict'
import {
    Authenticator,
    QrRendererUnavailableError,
    type TimeBasedCodeVerifier,
    type TimedVerification,
    type Payment,
    type QrPayload,
    type SensitiveText,
    type CounterMatch,
} from '@iexexchanger/authenticator'

/** A compile-time failure here indicates widening or accidental weakening of the public API. */
type RequireTrue<Condition extends true> = Condition
export type NumericTokensAreRejected = RequireTrue<number extends TimedVerification['code'] ? false : true>
export type AmountsStayExact = RequireTrue<number extends Payment['amount'] ? false : true>
export type TokenIsNotAnImage = RequireTrue<SensitiveText extends QrPayload ? false : true>
export type CountersStayExact = RequireTrue<CounterMatch['nextCounter'] extends bigint ? true : false>

const module = Authenticator.totp()
const registration = module.enroll({ issuer: 'Test', accountName: 'demo' })
// A known profile determines which fields can be used without extra null checks.
const reader = Authenticator.enrollmentUris()
const parsed = reader.parse(registration.uri.reveal(), module.profile)
const period: number = parsed.profile.periodSeconds
const accountName: string = parsed.accountName
const hotp = Authenticator.hotp()
const counterRegistration = hotp.enroll({ issuer: 'Test', accountName, initialCounter: 12n })
const counter: bigint = hotp.import(counterRegistration.uri.reveal()).initialCounter
const scan = Authenticator.scan()
const scanRegistration = scan.enroll('demo')
const serviceId: string = reader.parse(scanRegistration.uri.reveal(), scan.profile).serviceId
const noCounter: null = scanRegistration.initialCounter
const noService: null = registration.serviceId
assert.equal(period, 30)
assert.equal(accountName, 'demo')
assert.equal(counter, 12n)
assert.equal(serviceId, 'demo')
assert.equal(noCounter, null)
assert.equal(noService, null)

const verifier: TimeBasedCodeVerifier = module
const input = { secret: registration.secret, unixSeconds: 59 }
const code = module.generate(input).code.reveal()
const mixedKind: 'mixed-v1' = Authenticator.mixedCodes().profile.kind
assert.equal(mixedKind, 'mixed-v1')
await assert.rejects(Authenticator.qr().renderPng(registration.uri), QrRendererUnavailableError)
assert.equal(verifier.verify({ ...input, code })?.matchedStep, 1n)
await assert.rejects(import('@iexexchanger/authenticator' + '/dist/profiles.js'), {
    code: 'ERR_PACKAGE_PATH_NOT_EXPORTED',
})
