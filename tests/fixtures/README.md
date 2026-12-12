# Test data provenance

These are byte-identical copies of the PHP SDK v0.2.0 interoperability data at commit
`c15fd09f4ebc2115928eb72902da25bed8c4635a`. The Rust reference is
`125bace08ee1d7fda1de2cec8ce0af217c33aee9` in `crates/iex-otp`.

| File | Identifiers | Origin |
| --- | --- | --- |
| `otp.ndjson` | Rows 1–64 | Rust interoperability example, including RFC 4226 Appendix D and RFC 6238 Appendix B |
| `mixed-v1.tsv` | Rows 1–33 | Rust mixed-v1 examples |
| `letters-v1.tsv` | Rows 1–15 | Rust letters-v1 examples |
| `actions.tsv` | Rows 1–7 | Rust IEX-SIGN-2 operation examples |

The payment pair, adjacent counter collision and ten RFC 6287 QN08 answers are exercised
separately. Preserve input ordering and avoid regenerating expected results from this SDK.
`corepack pnpm test:php` compares all four files with the optional sibling checkout.
