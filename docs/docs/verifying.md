---
title: Verifying
sidebar_position: 4
---

# Verification

Verification is implemented natively in TypeScript (`src/verify/`) — no
external validator is shipped. Its structure mirrors the SEAL C reference
(`SealVerify`, `SealDoubleDigest`, `SealParse`) and is exercised against the
upstream SEAL-JS vector suite, ported 1:1 in `upstream-suite.test.ts`.

```ts
import { seal } from '@woss/seal-ts';

const results = await seal.validateBuffer(bytes, filename, {
  // Omit `dnsOverride` to resolve DNS TXT over DoH (Google → Quad9 → Cloudflare).
});
// results[i].valid, .auth, .revoked, .error
```

## Trust model: `valid` vs `auth`

- `valid: true` — the signature verified against the key that was used.
- `auth: true` — that key is the DNS-published key for the domain.

For records carrying an inline `pk=`, the signing key is the record's own, so a
self-signed record can be `valid: true` with `auth: false` (upstream SEAL-JS
behavior). Treat a record as bound to its domain only when **`valid && auth`**.

## Key resolution

Validation resolves the signer's public key from DNS TXT at the record's
`d=` domain. The DoH chain (Google → Quad9 → Cloudflare, 5 s abort each) keeps
verification dependency-free and browser-compatible. Pass `dnsOverride` to
inject records directly (tests, offline verification).

## Validation status

Every result carries a `status` from the spec's validation-state taxonomy
(v1.2.12 §Validation Status): `Valid`, `Valid/Suspect` (key date-revoked after
signing — corroborate against an independent proof of existence),
`Invalid/Malformed`, `Invalid/Tampered`, `Invalid/Revoked`,
`Invalid/Unauthenticated` (an exclusion range covers part of the SEAL record
itself), `Unverifiable` (DNS lookup failure, no record), or `Unattributable`
(inline `pk=` crypto-valid but not bound to the domain). `Valid/Unauthenticated`
(exclusion beyond the format's minimum) is spec-defined but not auto-detected —
minimum exclusions are per-format (FORMATS.md) data the verifier does not model.

## External files (ext=)

Records may reference companion files (`exta=<alg>:<encoding>`,
`ext.<label>=<filename>`, `extd.<label>=<digest>`). Pass
`externalFileReader` to `validateBuffer` to check them: each entry gets one of
the spec's states (`Error` for path violations — absolute paths, `..`
traversal, backslashes; `Missing`, `Inaccessible`, `Present`, `Matched`,
`Mismatched`, `Unknown`), attached as `result.externalFiles`. File access is
injected — the package never touches the filesystem itself; map filenames to
bytes with Node fs, fetch, or a test stub. When the signature is invalid, a
warning notes that external files are unverifiable. `formatExternalFiles`
renders the spec-shaped listing; filenames are sanitized before display.

## Known limitation: `da=sha224`

`sha224` records fail closed with an explicit error: WebCrypto has no SHA-224
digest and no pre-hashed ECDSA/RSA signature mode, so a signature over a
SHA-224 digest cannot be verified without a pure-TypeScript hash
implementation. The spec permits `sha224`; everything else (`sha1`, `sha256`,
`sha384`, `sha512`) validates.

## Conformance

The upstream suite (`upstream-suite.test.ts`), the frozen crypto fixtures
(`crypto-fixtures.test.ts`), and the sign→verify roundtrip are all green.
TXT parsing quirks, multiple-key domains, and revocation (`p=revoke`,
`r=<date>`) follow upstream behavior.
