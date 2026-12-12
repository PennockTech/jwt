# JWT / JWS test corpus

Test vectors collected from published specifications and reference
implementations, plus scripts to regenerate or independently re-check them.
Tests in `jose/jws` read the manifests here; every vector records where it
came from and what the expected outcome is.

## Layout and provenance

| Directory | Source | License |
|---|---|---|
| `rfc7515/` | RFC 7515 Appendix A.1–A.5 (HS256 with CRLF in the header, RS256, ES256, ES512, unsecured) | IETF Trust, code components under Revised BSD (TLP §4.e) |
| `rfc7519/` | RFC 7519 §3.1 (HS256 JWT, `exp` in 2011), §6.1 (unsecured), Appendix A.1 (JWE) | same |
| `rfc8037/` | RFC 8037 Appendix A.1, A.2, A.4 (Ed25519 key and `EdDSA` JWS; deterministic) | same |
| `rfc9964/` | RFC 9964 Appendix A.1: ML-DSA-44/65/87 key, JWS and raw values | same |
| `slhdsa-draft/` | draft-ietf-cose-sphincs-plus-11 Appendix B: SLH-DSA-SHA2-128s / SHAKE-128s keys, raw COSE signatures | same |
| `cookbook/` | [ietf-jose/cookbook](https://github.com/ietf-jose/cookbook) (RFC 7520 in JSON): JWS 4.1–4.8, JWK 3.1–3.5 | public domain (see `cookbook/LICENSE`) |
| `nats/` | nats-io/jwt v2.9.1 `testvectors/jwt_pq_vectors.json`, nats-io/nkeys v0.5.1 `testvectors/nkeys_pq_vectors.json` | Apache-2.0 (see `nats/LICENSE`) |
| `rfc7517/` | RFC 7517 Appendix B: an RSA JWK with `x5c` whose leaf holds the same key | IETF Trust, as above |
| `rfc7638/` | RFC 7638 §3.1: the thumbprint example (a key with `alg` and `kid`, which the thumbprint leaves out) | same |
| `wycheproof/` | [C2SP/wycheproof](https://github.com/C2SP/wycheproof) `testvectors_v1/json_web_signature_test.json` and `json_web_key_test.json`, at commit `c0cfeee0654850a5f407628a00381e6e685227cd` | Apache-2.0 (see `wycheproof/LICENSE`) |
| `acme/` | ACME (RFC 8555) requests made by `golang.org/x/crypto/acme` v0.54.0 against an in-memory CA (`gen/acme/`): new account with external account binding, kid-signed order, POST-as-GET, key rollover, ES256 account, revocation signed by the certificate key; and key authorizations | generated here |
| `cases/` | Positive and negative cases for the features planned in `FUTURE.md` (`gen/cases/`) | generated here |
| `nats/v1/` | NATS v1 account and user JWTs made by nats-io/jwt v1.2.2, the last v1 release (`gen/natsv1/`; fixed seeds, so the keys are stable but `iat` and `jti` are not) | generated here; Apache-2.0 as this repository |

`rfc-manifest.json` lists the RFC-derived vectors with:

* `token`, `key`: corpus-relative paths;
* `expect`: `valid`, `bad-signature`, `policy`, `jwe`, `key` or `parse`;
* `options`: verification options (eg a non-empty `signing_context`, which must fail);
* `reproducible` / `sign_key`: deterministic algorithms, where re-signing must
  reproduce the published signature byte-for-byte;
* `thumbprint`: the RFC 7638 thumbprint the key must produce.

## Notes on specific vectors

* RFC 9964's `kid` values are the RFC 7638 thumbprints of the keys (members
  `alg`, `kty`, `pub`), so they double as thumbprint tests.
* The RFC 9964 vectors are verified twice more with a non-empty ML-DSA context
  (`"NATS jwt v2"`, which the retracted nats-io/jwt v2.9.0 used), which must
  fail: RFC 9964 requires the empty context.
* The SLH-DSA draft gives signatures only in COSE form; `cose-raw-vectors.json`
  carries the exact COSE `Sig_structure` bytes, so the primitive and the AKP
  key encoding are tested without CBOR.  SLH-DSA AKP `priv` is the full 64-byte
  private key, not a seed (unlike ML-DSA).
* The NATS vectors use RFC 9964's empty ML-DSA context.  They replace those
  of nats-io/jwt v2.9.0 and nkeys v0.5.0 (both retracted), which used
  `"NATS jwt v2"`.
* Cookbook 4.5 uses detached content; its compact form has an empty payload
  and so must not verify on its own.

## Wycheproof

`jose/jws/wycheproof_test.go` checks every vector for *how* it fails, not
just that it does (an invalid signature must fail as a signature, not
because the kid is unknown).  Where we differ from Wycheproof's verdict the
test lists why: two vectors (tcId 367, 370) are byte-for-byte a valid one,
an upstream error; three keys carry an `alg` that does not match the token
(one is the typo `ES521`); two "valid" vectors need a decoder that skips
stray characters, which a strict one must not; and the JWK set cases that
Wycheproof marks ambiguous (mixed key types, duplicate kids) verify, as
does a ROCA-vulnerable key, which is not detected.

## ACME and the planned-feature cases

`acme/` comes from an independent client implementation; `cases/` is
written with the standard library only.  Every case is signed correctly
apart from the one fault it names, so it cannot fail for another reason:
`gen/verify_python.py` checks that with a third implementation (each
signature verifies, or exactly one does not when a signature failure is
the point).  RS256 and HS256 only, with fixed certificate templates, so
`gen/cases` reproduces every file byte for byte, which CI checks.

`cases/manifest.json` gives each case:

* `input`: `token`, and `key`, `payload` (a detached payload), `leeway`,
  `ignore_exp`, `jti` (an expected jti), `eab_key`, `acme`;
* `expect`: the `outcome` once the feature exists (a jwt exit status name)
  and a `reason` for the message;
* `binding`: true for an ACME inner JWS that does not bind the outer one,
  which is a signature failure (exit 3) although every signature verifies;
* `today`: the outcome now, while the feature is missing.  A case that
  expects a failure but is `ok` today is accepted silently now;
* `decision`: where the expectation is a proposal still to be settled.

`internal/cli`'s `TestPlannedFeatureCases` holds jwt to `today` where
present and `expect` otherwise, so each feature moves its cases from one to
the other as it lands.

## Regenerating and cross-checking

Scripts live in `gen/`; run Python with `-I` so nothing is imported from the
script directory.

```bash
# Fetch https://www.rfc-editor.org/rfc/rfcNNNN.txt for 7515 7517 7519 7638 8037 9964 into $RFCDIR, then:
python3 -I testdata/corpus/gen/extract_rfc.py "$RFCDIR" testdata/corpus
```

```bash
python3 -I testdata/corpus/gen/extract_slhdsa_draft.py draft-ietf-cose-sphincs-plus-11.txt testdata/corpus
```

```bash
# ACME requests from golang.org/x/crypto/acme (ECDSA signatures and the
# tls-alpn-01 certificates change on each run; RS256 and HS256 do not):
(cd testdata/corpus/gen/acme && go run . ../..)
# Planned-feature cases, byte for byte reproducible:
(cd testdata/corpus/gen/cases && go run . ../..)
```

```bash
# Independent verification of every "valid" vector, the ACME requests and the
# cases, with Python's cryptography package:
python3 -I testdata/corpus/gen/verify_python.py testdata/corpus
```
