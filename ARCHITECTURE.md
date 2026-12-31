# How the TypeScript SDK works

One client represents an issuer configuration. A credential resource represents one verification policy. The application owns the short-lived inputs and the durable state. This division lets a worker serve many devices without retaining their secrets or looking up a user's identity.

## Follow one sign-in

1. The application loads a credential after authenticating the request context. It reads the original profile, protected key, credential revision and most recently accepted position.
2. `auth.forProfile(profile)` selects the resource for that exact policy. A handler that already received the appropriate `TimeBasedCodeVerifier` or `CounterBasedCodeVerifier` type can skip selection.
3. Import the key through `secrets`. Supply the submitted string and trusted time or counter to `verify`. The resource validates the key policy, bounds the search and compares every eligible candidate of the required width.
4. The caller receives a match, an ordinary refusal or a typed error. Only the caller can [commit acceptance](SECURITY.md#consume-a-match-once). The resource remains ready for another device.

For new devices, `AuthenticatorOptions` supplies defaults for `totp`, `hotpDigits`, `mixedLength`, `letterLength` and the optional `qrRenderer`. Fixed challenge suites need no parameters. Each resource exposes its selected `profile` property. Changing defaults for future enrollments does not migrate any stored policy.

## Source map

| Responsibility | Source |
| --- | --- |
| Public exports and client assembly | `src/index.ts`, `src/authenticator.ts` |
| Immutable issuer settings and protocol discriminants | `src/profiles.ts` |
| Timed codes, counters, OCRA and Scan | `src/resources/` contains the handlers and their precise input and result types |
| Key ownership, Base32, issuance policy and recovery | `src/secrets/` |
| Setup links, identity, encrypted setup and profile checks | `src/enrollment/` |
| Arithmetic, matching and exact protocol bytes | `src/internal/positions.ts`, `src/internal/otp/`, `src/internal/scan-protocol.ts` |
| Optional local PNG backend | `src/qr/` |
| Failure types | `src/errors.ts` derives operational failures from `AuthenticatorError` |

The package exports only its root. `CredentialResources` associates a profile's `kind` with its concrete result type. Settings are copied before use so a later mutation cannot change the selected verifier. `Enrollment` narrows the service, account and counter fields when the protocol is known. Credentials, counters and secret-bearing outputs stay outside client configuration.

## Operations by resource

The six credential resources expose their selected profile alongside the operations below. Selecting a device with `forProfile` requires a trusted policy and does not generate a new key.

| Resource | Operations |
| --- | --- |
| `totp`, `hotp`, `mixed`, `letters` | `enroll`, `generateSecret`, `import`, `generate`, `verify` |
| `ocra` | `enroll`, `generateSecret`, `import`, `verify` |
| `scan` | `enroll`, `generateSecret`, `import`, `verify` and the five [challenge builders](#challenges) |
| `secrets` | `fromBytes`, `fromBase32` |
| `enrollment` | `parse`, `parseBatch`, `encrypt` |
| `recovery` | `generate` |
| `qr` | `renderPng` |

## Select a protocol

| Enrollment authority | Output | New key | Device input |
| --- | --- | --- | --- |
| `otpauth://totp` | 6–8 digits | 20, 32 or 64 bytes for SHA-1, SHA-256 or SHA-512 | Unix seconds, period 1–4,294,967,295 |
| `otpauth://hotp` | 6–8 digits | 20 bytes | Explicit event counter |
| `iexauth://mixed-v1` | 6–8 mixed symbols | 32 bytes | Unix seconds, 30-second step |
| `iexauth://letters-v1` | 6–8 uppercase letters | 32 bytes | Unix seconds, 30-second step |
| `iexauth://ocra-qn08` | 6 digits | 20 bytes | Original 8-digit decimal question |
| `iexauth://scan-v1` | 8 digits | 32 bytes | Exact operation, service ID and trusted Unix second |

The iEX TOTP preset uses SHA-256, eight digits, 30 seconds and exactly 32 key bytes. Standard numeric imports accept 16 through 1,024 decoded bytes. A profile-specific import checks the encoded options and retains the selected local key rule. A generic reader cannot infer that rule from a TOTP URI. Test third-party clients with the exact algorithm, width and period being issued.

### Time and event positions

The public input type `Position` admits safe integer numbers and `bigint`. Arithmetic uses `bigint` in the shared domain from zero through 2⁶³ − 1. All absolute positions and timestamps leave the SDK as `bigint`.

An interval covers `[validFrom, expiresAt)`. Its exclusive end must be representable. The caller independently selects zero through two neighboring steps in each direction. HOTP allows zero through ten extra forward positions. Generation can use the final integer. HOTP acceptance and enrollment must leave room for a successor.

`matchingPositions` keeps the first and last match. Timed verification rejects the whole submission if the first match belongs to consumed history. Otherwise it returns the latest match. HOTP accepts only when the two positions agree. This handles adjacent equal codes without keeping a cache or stopping the search at the first match.

### Setup and transfer

Each `enroll` obtains a fresh random credential. `generateSecret` is available for a host with its own provisioning format. Import retains the existing key. The Base32 path accepts canonical padded or unpadded text in either ASCII case. Recovery generation issues one through 100 independent 16-byte values.

`enrollment/protocol.ts` associates each authority with its ordered field set. The parser checks that vocabulary and uses the same order for canonical output. A single link is at most 8,192 UTF-8 bytes. A batch has 1–64 entries and a 256 KiB budget. A malformed item or repeated normalized identity rejects the batch. Account labels are NFC-normalized and limited to 192 bytes per component. `iex_domain` is an optional lowercase IDNA search hint. The [UTS #46 implementation](https://github.com/jsdom/tr46) validates the whole hostname, including bidirectional labels, joiners and DNS lengths. This matters even for an ASCII link because a Punycode label can affect the rules for adjacent labels. The SDK performs no DNS lookups.

`await auth.enrollment.encrypt(pending, unixSeconds)` loads the optional `@noble/ciphers` peer to seal the canonical URI with XChaCha20-Poly1305. The authenticated header is `IEXSETUP1:<issued-at>:`. The body is unpadded Base64url encoding of the nonce and authenticated ciphertext. Give the recipient the independent key through a separate channel. The issuer enforces a 300-second exclusive deadline. The built-in QR renderer admits at most 2,331 bytes and renders one level-M PNG in memory.

### Challenges

OCRA verifies the exact QN08 suite from [RFC 6287](https://www.rfc-editor.org/rfc/rfc6287). The caller supplies and consumes the original question. Scan accepts a maximum of 384 ASCII bytes and a remaining lifetime of 1–120 seconds. Store `revealPayload()` for the intended owner and operation. Never reconstruct the payload from a formatted display.

| Scan method | Wire action | Required fields beyond context |
| --- | --- | --- |
| `forPayment` | IEX-SIGN-1 PAY | Amount string, asset, recipient |
| `forWithdrawal` | IEX-SIGN-2 WITHDRAW | Amount string, asset, destination |
| `forPayoutDestinationChange` | IEX-SIGN-2 PAYOUT | IBAN or wallet type and destination |
| `forSecurityChange` | IEX-SIGN-2 SECURITY | Enable or disable MFA or a passkey |
| `forRoleChange` | IEX-SIGN-2 ADMIN | Grant or revoke the auditor or editor role for one user |

Each input includes `serviceId`, `unixSeconds` and `expiresAt`. The exported TypeScript request types constrain actions and categories. Each operation receives a fresh nonce. `verify` compares the exact original bytes and checks the enrolled service and deadline. It never executes the operation.

## Add a protocol or operation

1. Obtain independent device fixtures for issuance, verification, rejection and the exact time or counter boundaries. Start with a failing test through `Authenticator`.
2. Give a new protocol an explicit version, profile, key policy and enrollment field set. Update both directions of URI handling and the profile selector. Add a new Scan action to the existing action grammar when its envelope is unchanged.
3. Keep candidate calculation deterministic. Reuse timed or counter matching only if the new protocol has the same collision and consumption rules. Keep entropy in issuance and external effects in the host.
4. Add a runnable caller example, an import round trip, named or typed input checks and a consumer test for the packaged API. Update release notes for any public signature or default change.
5. Run `pnpm check`. It installs the packed archive into a separate consumer, checks declarations, runs the guides and exercises optional providers. With the installed PHP sibling at `../php`, run `pnpm test:php` to compare the public resource inventory, numeric codes, positions, canonical links, Scan deadlines and all four fixture files.

Review the [integration responsibilities](SECURITY.md) before enabling a new protocol. A passing SDK suite cannot establish the application's replay protection or device storage policy.
