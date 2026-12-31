# iEX Authenticator examples for TypeScript

Start with [TOTP verification](verify-totp.ts). The same code matches once and
then fails when the example supplies the updated acceptance history. The SDK
receives that history from the caller on every check.

## Run from a source checkout

Use the Node.js version in `.nvmrc` and the package manager specified in
`package.json`. The development install provides the optional `qrcode` renderer
and `@noble/ciphers` encryption backend.

```sh
corepack pnpm install --no-lockfile --ignore-scripts
corepack pnpm examples
```

To run just one example, compile the checkout and select its JavaScript output.

```sh
corepack pnpm build:tests
node .test-build/examples/verify-totp.js
```

The examples import `../src/index.js` to exercise the checkout. Use
`@iexexchanger/authenticator` in an installed application. Keep returned
steps, seconds and counters as `bigint` or exact decimal strings.

Each script runs independently with a public [reference value](../tests/fixtures/README.md)
or a disposable local registration. The scripts print outcomes and keep keys,
submitted codes, setup links and images out of the output.

## Set up a device

| Example                                            | What to look for                                                                             |
| -------------------------------------------------- | -------------------------------------------------------------------------------------------- |
| [Confirm a registration](create-enrollment.ts)     | Issue one pending key, simulate manual entry and verify the first code with `auth.totp`.     |
| [Import a setup link](parse-enrollment-uri.ts)     | Use `forProfile` to restore a six-digit TOTP device, check its label and read a mixed batch. |
| [Display a QR](render-qr-code.ts)                  | Give the protected URI directly to the local renderer and keep the PNG in memory.            |
| [Protect the setup image](encrypted-enrollment.ts) | Prepare an encrypted QR and a separate unlock key for a five-minute confirmation window.     |
| [Issue recovery codes](generate-recovery-codes.ts) | Request one replacement batch and inspect its size without displaying the values.            |

The enrollment simulation combines both sides in one process. In an application,
the device generates the first code. The service verifies the submitted code
against the pending key and records the accepted step when it activates the device.

## Check a sign-in

| Example                            | What to look for                                                                     |
| ---------------------------------- | ------------------------------------------------------------------------------------ |
| [TOTP](verify-totp.ts)             | Keep step zero as valid history and pass the accepted step into a later check.       |
| [HOTP](verify-hotp.ts)             | Start at counter 3, find a match at 5 and advance to 6.                              |
| [Text codes](verify-text-codes.ts) | Give a handler only the selected verifier for a six-symbol mixed or letters profile. |
| [OCRA](verify-ocra-response.ts)    | Preserve all eight characters of the original question, including leading zeros.     |

Enforce attempt limits and commit each successful acceptance atomically in
the host application. The [security guide](../SECURITY.md) explains how to
handle concurrent attempts and protect credentials.

## Review a Scan operation

[Issue a payment](create-scan-challenge.ts) to see how the exact decimal amount
and a fresh nonce become part of the pending request. Keep the original bytes
with the operation.

[Verify a withdrawal](verify-scan-response.ts) with a separate public fixture.
Its known response matches at second 159 and fails at the exclusive deadline
of 160. Neither example moves funds.
