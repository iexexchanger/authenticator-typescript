# Security and integration responsibilities

Use public reference values or synthetic data in reports. Report issues privately to
the maintainers and omit operational keys, codes, original transactions and images.

## Application responsibilities

- Keep every device's original profile, key and acceptance state together. Authenticate the user and confirm possession before enabling a fresh registration.
- Supply trusted whole Unix seconds or an exact counter. Keep device clocks and caller-controlled timestamps separate from verifier time.
- Enforce attempt limits and atomically consume the returned step, counter or challenge before granting access or executing a transaction. A repeated SDK call with the same inputs returns the same result.
- Bind Scan to the original stored operation and enrolled service ID. Preserve the original decimal string and deadline. Define the lifetime of OCRA questions in the application.
- Display a recovery batch only to the intended user. Protect the stored verification material, mark used values atomically and invalidate replaced batches.

## Sensitive data

Import raw key material as bytes or explicit Base32 text. Store credentials with protection
appropriate to the application. Treat setup URIs, rendered images and exported copies as keys.
Keep them out of logs, URLs used for network requests, analytics, exception reports and snapshots.
The wrappers redact ordinary JSON and Node inspection. Explicit disclosure, a debugger or
application-owned copies can still expose values. JavaScript cannot guarantee complete erasure
of memory. Keep a custom QR renderer local and trusted.

## Scope

The SDK performs local comparisons. It does not contact websites, manage sessions, connect
to a database, provision hardware, store mobile vault keys or perform biometric checks.
Tests use local fixtures and disposable credentials.
