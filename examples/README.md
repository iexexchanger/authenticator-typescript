# Executable examples

Run `corepack pnpm examples` from the package root after installing development dependencies.
The scripts use public test values or disposable registrations, with no network, file writes or storage.
Run a single script after `corepack pnpm build:tests` with `node .test-build/examples/verify-totp.js`.

| Script                                                | Purpose                                                           |
| ----------------------------------------------------- | ----------------------------------------------------------------- |
| [create-enrollment](create-enrollment.ts)             | Obtain a manual key and a setup URI without printing them.        |
| [parse-enrollment-uri](parse-enrollment-uri.ts)       | Import a compatible registration and check its account.           |
| [verify-totp](verify-totp.ts)                         | Check the RFC 6238 SHA-256 example and the previous step.         |
| [verify-hotp](verify-hotp.ts)                         | Read the correct successor after resynchronization.               |
| [verify-text-codes](verify-text-codes.ts)             | Check mixed-v1 and letters-v1 independently.                      |
| [verify-ocra-response](verify-ocra-response.ts)       | Preserve an eight-character question containing leading zeroes.   |
| [create-scan-challenge](create-scan-challenge.ts)     | Retain the original amount string and nonce.                      |
| [verify-scan-response](verify-scan-response.ts)       | Verify a separate reference payment against its original payload. |
| [generate-recovery-codes](generate-recovery-codes.ts) | Issue ten fresh backup values.                                    |
| [render-qr-code](render-qr-code.ts)                   | Render a PNG in memory using the optional `qrcode` peer.          |
