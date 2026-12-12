# iEX Authenticator TypeScript SDK

Enroll a device, verify a code or confirm an operation locally on Node.js 24 or newer.
Select an immutable module through `Authenticator`. The application supplies credentials,
time and counters. The SDK has no account database, network client or framework dependency.

[Русский старт](docs/quickstart.ru.md) · [Architecture](ARCHITECTURE.md) · [Security](SECURITY.md) · [Changes](CHANGELOG.md)

## Installation

Use an account with read access to the [private release](https://github.com/iexexchanger/authenticator-typescript/releases/tag/v0.1.0).
Download the archive and checksum in your application directory with the GitHub CLI.

```sh
gh release download v0.1.0 --repo iexexchanger/authenticator-typescript \
    --pattern 'iexexchanger-authenticator-0.1.0.tgz*'
shasum -a 256 -c iexexchanger-authenticator-0.1.0.tgz.sha256
npm install ./iexexchanger-authenticator-0.1.0.tgz
```

The package includes ESM, TypeScript declarations and these guides. Core operations require
only Node built-ins. For local PNG rendering, also run `npm install qrcode@^1.5.4`.

## Build from source

Select the Node version in `.nvmrc` and use the pinned pnpm version through Corepack.

```sh
corepack pnpm install --frozen-lockfile
corepack pnpm check
```

The checks produce `artifacts/iexexchanger-authenticator-0.1.0.tgz` and a SHA-256 checksum.
The source repository also includes [ten executable examples](https://github.com/iexexchanger/authenticator-typescript/tree/v0.1.0/examples)
and [interoperability fixtures](https://github.com/iexexchanger/authenticator-typescript/tree/v0.1.0/tests/fixtures).

## Verify an existing device

The first example uses the public SHA-256 example from RFC 6238 Appendix B.
For an application, supply its stored key, user-entered string and trusted Unix second.
Keep the original settings of each registered device.

```ts
import { Authenticator } from '@iexexchanger/authenticator'

const secret = Authenticator.secrets().fromBytes(
    Buffer.from('12345678901234567890123456789012', 'ascii'),
)
const match = Authenticator.totp().verify({
    secret,
    code: '46119246',
    unixSeconds: 59,
    lastAcceptedStep: 0n,
})

if (match === null) {
    throw new Error('The reference code did not match.')
}

console.log(match.matchedStep.toString()) // 1
```

Consume the matched step atomically before granting access. Pass `null` or omit
`lastAcceptedStep` only when there is no prior acceptance. Step zero is valid.
The default window checks the current interval. Set `window: { pastSteps: 1 }` to allow
one previous interval. Each direction supports zero to two steps.

The SDK accepts safe whole numbers and `bigint` inputs. Returned positions and absolute
times are always `bigint`. Use decimal strings for persistence or JSON and reconstruct
them with `BigInt`. Never convert an already rounded number into a counter.

## Enroll and import

```ts
import { Authenticator, TotpProfile } from '@iexexchanger/authenticator'

const module = Authenticator.totp()
const registration = module.enroll({ issuer: 'Example', accountName: 'demo@example.test' })
const restored = module.import(registration.uri.reveal())
const compatible = Authenticator.totp(TotpProfile.compatible())
const custom = Authenticator.totp(
    TotpProfile.custom({ algorithm: 'SHA512', digits: 7, periodSeconds: 45 }),
)

console.log(restored.profile.digits, compatible.profile.digits, custom.profile.digits)
```

Call `enroll()` once for a fresh key. The URI and `registration.secret.revealBase32()` carry
the same credential. Protect both. Confirm possession using that key before activation.
`generateSecret()` creates a key without a label. `profile` exposes the immutable settings.

| Entry point | New key | Behavior |
| --- | ---: | --- |
| `Authenticator.totp()` | 32 bytes | iEX SHA-256, eight digits, 30 seconds, strict key size |
| `Authenticator.totp(TotpProfile.compatible())` | 20 bytes | SHA-1, six digits, 30 seconds |
| `Authenticator.totp(TotpProfile.custom(settings))` | 20, 32 or 64 bytes | SHA-1, SHA-256 or SHA-512, 6–8 digits, 1–4,294,967,295 seconds |
| `Authenticator.hotp(6)` | 20 bytes | SHA-1, 6–8 digits with a caller-owned counter |
| `Authenticator.mixedCodes(8)` | 32 bytes | mixed-v1, 6–8 symbols, 30 seconds |
| `Authenticator.letterCodes(8)` | 32 bytes | letters-v1, 6–8 uppercase letters, 30 seconds |
| `Authenticator.ocra()` | 20 bytes | OCRA-1:HOTP-SHA1-6:QN08 |
| `Authenticator.scan()` | 32 bytes | Operation-specific IEX-SIGN-1 and IEX-SIGN-2 challenges |

For a trusted profile, use `module.import(uri)`. For inspection use
`Authenticator.enrollmentUris().parse(uri, expectedProfile)`. Without an expected
profile the parser preserves public wire settings. A standard URI cannot express
the stricter iEX key policy. With a known profile, TypeScript narrows the result. For example,
a HOTP registration always has a `bigint` initial counter and a Scan registration always has
a string service ID. `parseBatch(links)` checks the entire list before returning.

## Counter verification

```ts
import { Authenticator } from '@iexexchanger/authenticator'

const secret = Authenticator.secrets().fromBase32('GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ')
const match = Authenticator.hotp().verify({
    secret,
    expectedCounter: 3n,
    code: '254676',
    lookAhead: 2,
})

if (match !== null) {
    console.log(match.nextCounter.toString()) // 6
}
```

With look-ahead zero to ten, the match must be unique. Replace the stored counter only
if it still equals the position checked. The SDK returns both `matchedCounter` and
`nextCounter`. Device-side calculation uses `generate({ secret, counter })` or
`generate({ secret, unixSeconds })`. A timed result contains `code`, `timeStep`,
`validFrom` and the exclusive `expiresAt`.

## Operations and recovery

- `ocra().verify({ secret, question, response })` compares a six-character answer to the original eight-digit question. Both remain strings.
- `scan().enroll(serviceId)` uses an ASCII service identifier. The five constructors are `forPayment`, `forWithdrawal`, `forPayoutDestinationChange`, `forSecurityChange` and `forRoleChange`. Each receives one typed object with `serviceId`, `unixSeconds`, `expiresAt` and operation fields.
- Keep `challenge.revealPayload()` with the pending operation. Pass those original bytes as `originalPayload` to `scan().verify` with `expectedServiceId`, `secret`, `response` and `unixSeconds`. The application consumes a successful challenge exactly once.
- `recoveryCodes().generate()` issues ten backup codes by default. Each value has a `reveal()` method. The application owns redemption.
- `await Authenticator.qr().renderPng(registration.uri)` returns PNG bytes. It also accepts a Scan challenge. Pass an implementation of `QrCodeRenderer` to `Authenticator.qr(renderer)` to use a trusted local alternative for one call.

## Validation and checks

Wrong OTP values return `null`. OCRA and Scan mismatches return `false`. Invalid setup,
key, counter and time inputs raise typed subclasses of `AuthenticatorError`. Handle these
separately from ordinary verification failures. Passing a missing or non-object request
to a generator or verifier raises `InvalidInputError`. A missing PNG peer raises
`QrRendererUnavailableError`. A backend initialization or encoding failure raises
`QrRenderingError`. Never log inputs or disclosed credentials.

Run `corepack pnpm examples` for the ten scripts in `examples/`. Use `corepack pnpm test`
for the standalone suite or `corepack pnpm coverage` for coverage thresholds.
`corepack pnpm test:package` checks every packaged path and byte, installs the archive in a fresh
offline project, compiles consumer code without DOM types and runs without a QR backend.
The optional `corepack pnpm test:php` additionally compares with the sibling PHP SDK.
