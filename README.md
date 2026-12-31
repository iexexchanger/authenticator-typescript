# iEX Authenticator for TypeScript

**iEX Authenticator** is a mobile app for two-factor authentication (2FA). Users can generate one-time sign-in codes and approve payments on their phones, even offline. No iEX account is required.

The **TypeScript SDK** runs on your Node.js server. Use it to pair a phone with a user account, check sign-in codes and verify that a payment approval matches the details the user reviewed. The SDK makes no network requests.

| Use case | What the user does | What your Node.js application does |
| --- | --- | --- |
| [Set up two-factor authentication](#enroll-a-device) | Scans a setup QR code and enters the first code on your site. | Creates a key for the device and verifies the first code before enabling 2FA. |
| [Sign in](#verify-a-sign-in) | Enters a password, then the one-time code from the app. | Checks the code and records its use before starting a session. |
| [Approve a payment](#approve-a-payment-with-iex-scan) | Scans a payment QR code, reviews the amount and recipient, then enters the approval code on your site. | Verifies the code against that exact payment and accepts it only once. |

## Install

```sh
npm install @iexexchanger/authenticator
```

## Verify a sign-in

Start with a time-based one-time password (TOTP). With the default settings, the phone shows a new code every 30 seconds. Your server can check it independently using the same key and its own clock.

Save this example as `check.mts` and run `node check.mts` from your project directory. It uses a [public test key and code](https://www.rfc-editor.org/rfc/rfc6238#appendix-B) at a fixed time, so you can try it without a phone.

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

console.log(`Matched step ${match.matchedStep}`)
```

You should see `Matched step 1`. A step identifies the interval that produced the code. Step zero covers seconds 0–29 and step one covers seconds 30–59 in this example.

### Accept a code once

The SDK keeps no history between requests. If two requests arrive together, both can match the same code. Your application must let only one of them update the device record and start a session.

1. After checking the password, load the account's active device, protected key, saved [profile](#choose-a-profile), credential revision and last accepted step together.
2. Select the device's verifier with `auth.forProfile(storedProfile)`. Load its key with `auth.secrets.fromBytes()` or `auth.secrets.fromBase32()`. Keep the submitted code as a string to preserve leading zeros.
3. Pass whole Unix seconds from the server clock, for example `Math.floor(Date.now() / 1000)`. Use `null` for `lastAcceptedStep` only when the device has no previous acceptance. Zero is a valid step.
4. Reject a `null` result. On a match, save `matchedStep` only if the account, active device, revision and previous step still match the record you loaded. Require exactly one updated row and wait for the transaction to commit before granting access.

The [PostgreSQL example](SECURITY.md#consume-a-match-once) shows the conditional update, including first use.

### Keep time and counters exact

The SDK accepts safe integers and `bigint` for times and counters. It returns steps, counters and timestamps as `bigint`. Use `.toString()` before putting these values in JSON and `BigInt(text)` when reading them back. Converting a rounded JavaScript number to `bigint` cannot restore lost digits.

## Enroll a device

Enrollment links a phone to an account. Your server creates a fresh key and the user scans a setup QR code or enters the key manually. Both options must come from the same call to `enroll()`.

This example selects a six-digit TOTP profile and reads the setup link back to check its issuer and account label. It keeps the key and link in memory.

```ts
import { Authenticator, TotpProfile } from '@iexexchanger/authenticator'

const auth = new Authenticator({ totp: TotpProfile.compatible() })
const pending = auth.totp.enroll({
    issuer: 'Example',
    accountName: 'demo@example.test',
})
const restored = auth.totp.import(pending.uri.reveal())

if (restored.issuer !== pending.issuer || restored.accountName !== pending.accountName) {
    throw new Error('Unexpected setup identity.')
}
```

Reading the link back tests the setup format. To confirm that the user has set up the phone, ask for the first code it generates.

| Stage | What your application does |
| --- | --- |
| Issue | Authenticate the owner. Store the protected key, profile, account, pending enrollment ID and a short expiry together. |
| Present | Render `pending.uri` locally or show `pending.secret.revealBase32()` on the authenticated setup screen. Both reveal the same key. |
| Confirm | Verify the first code against the pending key and the server clock before the enrollment expires. |
| Activate | In one transaction, mark the enrollment ID as used, save the first accepted step, activate the device and retire any credential it replaces. |

To help users find an account on their phone, add `searchDomain: 'login.example.test'` to the enrollment input. The app uses the hostname for local search. The SDK never contacts it.

### Optional setup tools

| Goal | How to do it |
| --- | --- |
| Display a setup QR code | Install `qrcode` and call `await auth.qr.renderPng(pending.uri)`. The SDK returns PNG bytes in memory. You can also supply a trusted `qrRenderer` when constructing the client. |
| Protect the setup QR code | Install `@noble/ciphers` and call `const packet = await auth.enrollment.encrypt(pending, unixSeconds)`. Render `packet.qr` and deliver `packet.unlockKey()` through a separate authenticated channel. |
| Inspect setup links | Call `auth.enrollment.parse(uri)` or `auth.enrollment.parseBatch(uris)`. Check the issuer and account independently. For a known profile, use the selected resource's `import()`. |
| Help users regain access after losing a phone | Call `auth.recovery.generate()` to issue recovery codes. Show the batch once, protect the verification data and mark each code as used atomically. Revoke replaced batches. |

Encrypted setup allows five minutes for confirmation. Reject confirmation at or after `packet.expiresAt`. Anyone with both pieces can still recover the setup link offline. Keep keys, setup images, links and recovery codes out of logs and analytics.

## Choose a profile

A profile describes how the phone generates codes. One `Authenticator` client supports all of the following methods. Use the client's defaults for new devices and `auth.forProfile(storedProfile)` for an existing credential. TypeScript selects the verifier type from the profile's `kind`.

| Resource | Default behavior | Successful result | What to save or update |
| --- | --- | --- | --- |
| `auth.totp` | Eight digits every 30 seconds | `matchedStep` and `offsetSteps` | The matched step |
| `auth.mixed` | Eight letters and digits every 30 seconds | `matchedStep` and `offsetSteps` | The matched step |
| `auth.letters` | Eight uppercase letters every 30 seconds | `matchedStep` and `offsetSteps` | The matched step |
| `auth.hotp` | Six digits on request, starting at counter zero | `matchedCounter` and `nextCounter` | The next expected counter |
| `auth.scan` | Eight-digit response to a specific operation | `true` | Mark the operation as approved once |
| `auth.ocra` | Six-digit answer to an eight-digit question | `true` | Mark the question as used |

The default iEX TOTP profile uses SHA-256 and a 32-byte key. `TotpProfile.compatible()` selects SHA-1, six digits and a 30-second period. For custom settings, pass the issuer's algorithm, digit count and period to `TotpProfile.custom({ algorithm: 'SHA512', digits: 8, periodSeconds: 45 })`. Store the original profile with each credential because a setup link cannot express every key requirement.

Timed verification checks the current interval by default. The `window` option allows up to two earlier and two later steps independently. Keep the window small and limit attempts on the server.

### Recover a counter that moved ahead

A counter-based one-time password (HOTP) advances whenever the user requests a code. In this [HOTP example](https://www.rfc-editor.org/rfc/rfc4226#appendix-D), the server expects counter 3 and the user has skipped two codes. A look-ahead of two checks positions 3, 4 and 5.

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

if (match === null || match.matchedCounter !== 5n || match.nextCounter !== 6n) {
    throw new Error('Expected a match at position 5.')
}
```

Save `nextCounter` (6) only if the same credential still expects 3. Advancing from 3 to 4 would leave the accepted position available again. The SDK allows up to ten extra positions and returns `null` for an ambiguous match.

## Approve a payment with iEX Scan

With **iEX Scan**, the user sees the amount and recipient on their phone before approving a payment. The response covers the service, amount, asset, recipient, unique request identifier and deadline.

1. Pair the phone with your service using `auth.scan.enroll(serviceId)`. Keep the Scan key separate from the sign-in key.
2. [Create a payment request](https://github.com/iexexchanger/authenticator-typescript/blob/main/examples/create-scan-challenge.ts) with `auth.scan.forPayment()`. Supply the amount as a decimal string and set a deadline within 120 seconds. Save `challenge.revealPayload()` exactly as issued with the pending payment and its owner.
3. Use the [local QR renderer](#optional-setup-tools) to display the payment with `await auth.qr.renderPng(challenge)`. The user checks the details, confirms on the phone and enters the eight-digit response on your site.
4. Verify the response against the saved request and the service ID from the device registration. If the recipient or amount changes, cancel the pending request and ask the user to review a new one.

This example checks a payment of **45.12 USD to A-24** using public test data. The response matches one second before expiry and fails at the deadline.

```ts
import { Authenticator } from '@iexexchanger/authenticator'

const auth = new Authenticator()
const payment = {
    secret: auth.secrets.fromBytes(Buffer.from('12345678901234567890123456789012', 'ascii')),
    originalPayload: 'IEX-SIGN-1|demo|PAY|45.12|USD|A-24|0123456789abcdef0123456789abcdef|160',
    expectedServiceId: 'demo',
    response: '92618646',
}

if (!auth.scan.verify({ ...payment, unixSeconds: 159n })) {
    throw new Error('Expected the payment response to match.')
}

if (auth.scan.verify({ ...payment, unixSeconds: 160n })) {
    throw new Error('An expired payment request was accepted.')
}
```

The SDK verifies a response. Your server decides whether to execute the payment. Check the owner, expiry and unused status in the same transaction that records approval. The [operation guide](ARCHITECTURE.md#challenges) also covers withdrawals, payout destinations, security settings and role changes.

### Answer a numeric challenge with OCRA

Use OCRA when your site displays an eight-digit question and the user types it into the app to get a six-digit answer. Pass the original question and response as strings to `auth.ocra.verify({ secret, question, response })` to preserve leading zeros. The answer covers the question alone. Your server links that question to the intended action, enforces its deadline and accepts it once.

## Handle failures

| Outcome | Recommended action |
| --- | --- |
| `null` from a timed or counter verifier | Refuse the submission. Leave the stored step or counter unchanged. |
| `false` from OCRA or Scan | Refuse the operation. Always verify the response on the server. |
| `AuthenticatorError` | Stop the attempt. Handle invalid inputs, configuration and provider failures at the application boundary. Log a safe error category and correlation ID. |
| A match followed by a failed commit | Withhold access. Reload the device or pending operation before deciding whether the user can try again. |

## Examples and further reading

The [TypeScript examples](https://github.com/iexexchanger/authenticator-typescript/tree/main/examples) cover enrollment, sign-in, recovery and approvals. Each runs independently with test data.

- [Architecture](ARCHITECTURE.md) explains how the client selects a profile and processes a sign-in.
- [Security](SECURITY.md) covers key storage, rate limits and concurrent requests.
- [Changelog](CHANGELOG.md) lists changes to the SDK.

The package exports ES modules and TypeScript declarations. For type checking, use `NodeNext` and install `@types/node` for Node.js globals such as `Buffer`. Use `.mts` files or set `"type": "module"` in your application.

To run the checks from a source checkout, use the runtime in `.nvmrc` and the package manager in `package.json`. Run `corepack pnpm install --no-lockfile --ignore-scripts` followed by `corepack pnpm check`.

## License

[MIT](LICENSE) © 2026 iEXExchanger
