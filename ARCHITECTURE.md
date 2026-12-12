# TypeScript SDK architecture

## Boundaries

`src/index.ts` is the only package export. `Authenticator` exposes factories and stateless
services. Select one profile per credential. A handler may accept `TimeBasedCodeVerifier`,
`CounterBasedCodeVerifier` or `QrCodeRenderer` without depending on the full entry point.
Configuration and returned results are immutable. The SDK never reads a clock, opens a
connection, stores acceptance state or invokes an application callback to authorize an action.

| Directory | Responsibility |
| --- | --- |
| `src/profiles.ts` | Validate TOTP settings and distinguish wire parameters from a trusted key policy. |
| `src/secrets/` | Bound key sizes, enforce canonical Base32, issue fresh keys and recovery values. |
| `src/enrollment/` | Validate URI schemas, identity and byte limits, then serialize a canonical registration. |
| `src/otp/` | Calculate one deterministic code, enforce time boundaries and evaluate verification windows. |
| `src/challenges/` | Check OCRA QN08 and bind Scan actions to exact original bytes and deadlines. |
| `src/qr/` | Isolate the optional image backend and support a caller-provided local renderer. |
| `src/internal/` | Share exact integer checks, identifier grammar and redacted diagnostics. |
| `tests/` | Exercise the public API with fixed vectors, round trips, protocol boundaries and an independent PNG decoder. |
| `tools/` | Build and verify the archive, run examples and optionally compare against the sibling PHP package. |

## Key ownership

The importer accepts a Uint8Array view, including a Buffer or an array from another Node
context. It copies the visible range into private storage. Explicit byte exports return new
arrays. HMAC computation reads the owned bytes without creating an exported key copy per
candidate. Each calculation uses a separate HMAC context. The host still owns storage,
lifetime and disposal of any copies it exports.

## Numeric boundaries

A `Position` accepts a safe integer or a bigint in the inclusive range 0 through
9,223,372,036,854,775,807. Converting an unsafe number after the loss of precision would
change the signed moving factor. Positions are converted to bigint before calculation.

A timed code covers the half-open interval beginning at the whole step times its period.
The expiry must be representable. Verification clips both ends to complete intervals,
checks every eligible candidate and returns the highest matching step. A simultaneous
match on consumed history rejects the entire check. HOTP accepts one unique matching
position and leaves room for its successor. The final signed 64-bit counter is valid for
generation only. Keep atomic acceptance in the host application.

## Protocols

Numeric OTP uses an eight-byte big-endian moving factor and RFC 4226 dynamic truncation.
Text profiles use a 30-second period. Their HMAC message contains the version-specific
domain, a width byte, eight bytes of step and a four-byte retry index. Mixed codes read
five-bit groups and require a letter and a digit. Letters use bytes below 234. Both
protocols stop after 64 attempts.

OCRA encodes an eight-digit decimal question as hexadecimal, pads the right side to
128 bytes and prefixes the suite plus a NUL byte. Scan payments use IEX-SIGN-1. Withdrawals,
payout changes, feature changes and role changes use IEX-SIGN-2. The payload is at most
384 ASCII bytes and contains eight pipe-delimited fields. Verification checks the issuing
service, field grammar, version, 16-byte lowercase hexadecimal nonce and remaining lifetime
of 1–120 seconds. It compares the original bytes without rebuilding the operation.

## Registration

Input links are limited to 8,192 UTF-8 bytes. Split delimiters before decoding. Decode once,
preserve literal plus signs and normalize labels to NFC. Issuer and account labels must
each fit 192 bytes before and after normalization following space trimming.
Text protocol widths use one literal digit. Scan service IDs are exact ASCII identifiers.
A batch checks the 64-item and 256 KiB budgets before importing. Each raw URI is measured
once and the parser consumes the same string that passed the size check. Normalized duplicates fail
the whole operation. A module-specific import checks the expected wire fields before
applying its immutable key policy.

## Distribution

The package has one ESM build with declaration files, compatible with Node 24 ESM and
CommonJS consumers. The optional PNG driver loads on first use. The declaration consumer
test provides only the ES2024 and Node types. The archive contains no tests, PHP helper,
framework integration, development instructions or generated cache.
