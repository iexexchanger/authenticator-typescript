# Release notes

## 1.0.3 · 2026-12-31

This release declares the [MIT license](LICENSE) in the package metadata and includes the full license text with the SDK. The public API and verification behavior are unchanged.

## 1.0.2 · 2026-12-31

Install the first stable TypeScript release with `npm install @iexexchanger/authenticator`. Applications using the earlier static API need to update their calls. Existing device keys and wire formats remain usable with their original settings. Changing the SDK alone does not require users to enroll again.

### Application changes

1. Construct `new Authenticator()` once per issuer configuration. Use `AuthenticatorOptions` to set issuance defaults or supply a trusted local renderer.
2. Read the six named credential resources directly. For different saved policies in one worker, select a resource with `forProfile(profile)`. Static selectors and compatibility methods are unavailable.
3. Issue with `enroll`, restore known devices with `import`, and check submissions with `verify`. Use `enrollment.parse` and `enrollment.parseBatch` only to inspect unclassified links. Both reject extra policy arguments.
4. Retain the current position and challenge state outside the SDK. Keep submitted values as strings. Read steps, counters and timestamps as `bigint`. Pass a whole `number` only within the safe integer range.

### Implementation and distribution

- Validate search hints with strict whole-host IDNA checks on both issuance and import. The bundled manifest installs `tr46`, which loads on the first search hint.
- Keep Node-specific implementation details out of the root declarations. Test a minimal consumer before enabling Node types for the examples.
- Separated protocol settings, URI interpretation, bounded candidate searches, matching decisions and optional image rendering.
- Added `searchDomain` for all six registration formats and optional encrypted setup through `@noble/ciphers`. The package uses a single typed root export for Node.js 24.
- Added isolated consumer checks for installed release contents, executable README programs and optional provider behavior. Production archives exclude development settings, tooling, source tests, local overrides and dependency locks.

The [quickstart](README.md) and [acceptance rules](SECURITY.md) cover the current caller contract.
