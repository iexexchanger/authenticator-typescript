# Interoperability fixtures

The four files match [the native OTP project at d440e4ccc265](https://github.com/iexexchanger/authenticator/tree/d440e4ccc265c4c2ee1d854870a8d67c3e2b0815/crates/iex-otp). The suite needs only the local copies. Each key comes from a public example or a synthetic test.

| File | Rows | Independent source |
| --- | --- | --- |
| `otp.ndjson` | 1–64 | Native interoperability example including [RFC 4226 Appendix D](https://www.rfc-editor.org/rfc/rfc4226#appendix-D) and [RFC 6238 Appendix B](https://www.rfc-editor.org/rfc/rfc6238#appendix-B) |
| `mixed-v1.tsv` | 1–33 | Native mixed alphabet cases |
| `letters-v1.tsv` | 1–15 | Native uppercase alphabet cases |
| `actions.tsv` | 1–7 | IEX-SIGN-2 actions for service `demo` with an exclusive deadline of 160 |

The text and action fixtures use the public 32-byte SHA-256 key. Separate tests cover the IEX-SIGN-1 payment, adjacent collision at positions 910737 and 910738 and the QN08 responses in [RFC 6287 Appendix C](https://www.rfc-editor.org/rfc/rfc6287#appendix-C).

To refresh the reference, run `cargo run --quiet --locked -p iex-otp --example interoperability` from the native checkout. Compare its output and the three original files in `crates/iex-otp/tests/data/` byte for byte before replacing a fixture. Preserve row ordering and record the revision. The TypeScript package's optional `pnpm test:php` checks for drift between SDKs.
