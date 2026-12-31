# iEX Authenticator for TypeScript

Enroll a device, verify one-time codes and check operation approvals in Node.js. The SDK works offline. It retains the issuer's settings while every call receives its own key and trusted time, counter or challenge.

[Enrollment](#enroll-a-device) · [Profiles](#choose-a-profile) · [One-time acceptance](SECURITY.md) · [Architecture](ARCHITECTURE.md) · [Changes in 2.0](CHANGELOG.md)

## Install

Use **Node.js 24 or newer**. Install the verified release archive in the application that will check codes.

```sh
npm install ./iexexchanger-authenticator-2.0.0.tgz
```

The package exports ESM and TypeScript declarations at `@iexexchanger/authenticator`. Verification uses Node built-ins. The installer includes `tr46` for international search domains. Its Unicode tables load only when you provide a hostname. The QR and encryption providers remain optional.

The examples use Node's `Buffer` and `console`. For a TypeScript service on Node 24, add the matching type definitions to your development dependencies.

```sh
npm install --save-dev @types/node@24
```

Use an ESM project with `"type": "module"` or save the examples as `.mts`. Set TypeScript's `module` to `NodeNext`, use a target of `ES2020` or newer for bigint literals and include `"node"` in `compilerOptions.types` when selecting ambient packages explicitly.

## Verify a sign-in

This complete example uses the SHA-256 key from [RFC 6238 Appendix B](https://www.rfc-editor.org/rfc/rfc6238#appendix-B). The code for step 1 is valid through Unix second 59.

```ts
import { Authenticator } from '@iexexchanger/authenticator'

const auth = new Authenticator()
const secret = auth.secrets.fromBytes(Buffer.from('12345678901234567890123456789012', 'ascii'))

const match = auth.totp.verify({
    secret,
    code: '46119246',
    unixSeconds: 59,
    lastAcceptedStep: 0n,
})

if (match === null) {
    throw new Error('The reference code did not match.')
}

console.log(match.matchedStep.toString())
```

For real requests, load the original key with `fromBytes()` or `fromBase32()`. Keep the code as a string so leading zeros survive. Use whole Unix seconds from the server. Step zero is valid history.

**Before granting access**, atomically record `matchedStep` for the active credential. Reject this attempt if another request already consumed the step. The [transaction example](SECURITY.md#consume-a-match-once) shows how to handle concurrent sign-ins.

Inputs accept safe whole numbers and `bigint`. Returned steps, counters and timestamps are `bigint`. Use decimal strings when crossing a JSON boundary. Converting a rounded JavaScript number to `bigint` cannot restore lost precision.

## Enroll a device

Select the issuance policy once. This example uses the conventional six-digit preset. It reads its own link to demonstrate how to restore a registration under a known profile.

```ts
import { Authenticator, TotpProfile } from '@iexexchanger/authenticator'

const auth = new Authenticator({ totp: TotpProfile.compatible() })
const pending = auth.totp.enroll({
    issuer: 'Example',
    accountName: 'demo@example.test',
})
const restored = auth.totp.import(pending.uri.reveal())

if (restored.accountName !== pending.accountName) {
    throw new Error('Unexpected setup identity.')
}
```

1. Keep the pending key, profile, account and expiry together. Every `enroll()` call issues a new key.
2. Show the URI through a trusted local QR renderer or disclose `pending.secret.revealBase32()` for manual entry. Both give access to the same credential.
3. Verify the first code supplied by the device against that pending key. Activate the registration and consume the match in one transaction.

For local account search, add `searchDomain: 'example.test'` to the enrollment input. Omit it for a standard link. The SDK never visits the hostname.

## Choose a profile

Use a named resource for the configured defaults. When a device uses another policy, call `auth.forProfile(storedProfile)` with the trusted settings retained at enrollment. Its return type follows the profile.

| Resource | Issuance defaults | Result of `verify()` |
| --- | --- | --- |
| `auth.totp` | SHA-256, 8 digits, 30 seconds, 32-byte key | Matched step and signed offset, or `null` |
| `auth.hotp` | SHA-1, 6 digits, counter starts at 0 | Matched and next counter, or `null` |
| `auth.mixed` | 8 letters and digits, 30 seconds | Same as TOTP |
| `auth.letters` | 8 uppercase letters, 30 seconds | Same as TOTP |
| `auth.ocra` | OCRA QN08, 8-digit question, 6-digit answer | `boolean` for the original question |
| `auth.scan` | iEX Scan, 8-digit response | `boolean` for the stored operation, service and deadline |

`TotpProfile.compatible()` selects SHA-1, six digits and 30 seconds. `TotpProfile.custom({ algorithm: 'SHA512', digits: 8, periodSeconds: 45 })` describes an issuer with different parameters. Preserve the strict iEX key policy separately from the URI.

A counter-only handler can depend on the verification interface alone.

```ts
import { Authenticator, type CounterBasedCodeVerifier } from '@iexexchanger/authenticator'

const auth = new Authenticator()
const counter: CounterBasedCodeVerifier = auth.forProfile({ kind: 'hotp', digits: 6 })
const match = counter.verify({
    secret: auth.secrets.fromBytes(Buffer.from('12345678901234567890', 'ascii')),
    code: '254676',
    expectedCounter: 3n,
    lookAhead: 2,
})

if (match === null || match.nextCounter !== 6n) {
    throw new Error('Expected a match at position 5.')
}
```

By default a timed check uses only the current interval. A `window` can permit up to two past and two future steps independently. HOTP permits up to ten extra forward positions. Ambiguous counter matches return `null`.

## Setup tools and approvals

| Task | Operation | Requirement |
| --- | --- | --- |
| Inspect one link or a batch | `auth.enrollment.parse(uri)` or `parseBatch(uris)` | Check issuer and account independently. Use the selected resource's `import()` for a known profile. |
| Protect a pending setup | `await auth.enrollment.encrypt(pending, unixSeconds)` | Install `@noble/ciphers@^2.5.0`. Render the returned `qr`, deliver `unlockKey()` separately and enforce the five-minute expiry. |
| Render a PNG in memory | `await auth.qr.renderPng(pending.uri)` | Install `qrcode@^1.5.4` or supply a trusted `qrRenderer` in the constructor. |
| Issue recovery codes | `auth.recovery.generate()` | Ten by default. The host protects, replaces and redeems each value once. |
| Request a Scan approval | `auth.scan.forPayment(input)` | Keep the exact payload, including amount spelling. Check the original service and consume the operation once. |

A wrong code returns `null` or `false`. Invalid configuration, unusable keys and provider failures raise typed errors derived from `AuthenticatorError`. Keep all failure paths closed to authorization.

## Develop from source

The [eleven runnable examples](https://github.com/iexexchanger/authenticator-typescript/tree/main/examples) cover setup, code verification, recovery and approvals. Use the Node version in `.nvmrc` and the pnpm version in `package.json`.

```sh
pnpm install --no-lockfile --ignore-scripts
pnpm check
```

The checks compile strict TypeScript, verify formatting, run coverage and execute the examples. A separate application installs the archive from `artifacts/` without the optional providers and runs the three programs above. See [architecture and extension points](ARCHITECTURE.md) for cross-language checks.
