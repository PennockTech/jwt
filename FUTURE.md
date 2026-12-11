# Future work

Ideas considered for `jwt` and deliberately left for later, with what each
would take. None is promised.

## Scope

`jwt` is for JWTs and the JOSE ecosystem around them. Something belongs here
if it is a JWT or part of that ecosystem, transforms data for it (base64url,
PEM and JWK conversion, certificates in `x5c`), or uses keys in a closely
adjacent way. Session cookies that are not JWTs (Rails, Flask, Express and
the like) are out of scope.

`jwt hmac` is the one stretch of that rule: webhook signatures are not
JWTs, but they are the same HMAC secrets, the same mistakes (a newline in
the secret, re-serialized JSON) and the same constant-time comparison, and
people debugging one are often debugging the other.

## Planned for v0.3.0

Small gaps found by comparing `jwt` with go-jose:

- **Detached payloads** (RFC 7515 Appendix F): verify a JWS whose payload
  segment is empty against a payload given separately, from a file or
  stdin. Today such a token fails as a bad signature (the JOSE Cookbook's
  example 4.5 is a test that expects that failure).
- **JWK certificate self-checks** (RFC 7517 §4.7–4.9): when a key file or
  key set holds `x5c`, the leaf certificate's key must be the JWK's key, and
  `x5t` and `x5t#S256` must match the leaf. Token headers get these checks
  already; keys do not.
- **`iat` in the future**: refuse a token issued later than now plus
  `--leeway`. RFC 7519 does not require this, but a clock or issuer is
  misconfigured if it happens.
- **Expected `jti`**: a value to match exactly, as `--iss` and `--sub` do.
  Today `--require jti` only demands that it is present.

## ACME

Anything ACME (RFC 8555) needs is probably in scope, for debugging captured
requests. None of it is encryption. ACME requests are JWSs in the flattened
JSON serialization (RFC 7515 §7.2.2), never compact, with only a protected
header: `alg`, `nonce`, `url`, and either `jwk` (new accounts, revocation
by certificate key) or `kid` (the account URL). External account binding
nests an HMAC-signed JWS over the account key in the payload, and key
rollover nests a JWS signed by the new key. POST-as-GET has an empty
payload, which is not a detached one. Challenges use the key's RFC 7638
SHA-256 thumbprint. So this would need:

- decoding and verifying the flattened JSON serialization, refusing an
  unprotected header;
- verifying with the embedded `jwk` as the key that the token chose
  (exit 8), as for NATS tokens that carry their issuer's key;
- showing and verifying the nested JWSs.

Building and sending requests (fetching nonces, talking to a CA) would make
`jwt` an ACME client, which is out of scope.

## Signing with keys held elsewhere

Probably out of scope: KMS, HSM and agent signing pull in large dependency
chains (cloud SDKs) or cgo (PKCS #11), and release binaries are built
without cgo. It could come back if a small route does the job, such as an
external command that is given the signing input and prints the signature
(`jwt sign` already verifies every token before printing it, so a wrong
signature cannot get out), or `ssh-agent` through `golang.org/x/crypto`,
which reaches keys in YubiKeys, the Secure Enclave and password managers
for Ed25519, ECDSA and RS256/RS512.

## Bound tokens

Tokens bound to something else, and the checks that tie them together:

- **`at_hash` and `c_hash`** (OpenID Connect Core): check
  an ID token's hash of its access token or authorization code, given that
  token or code (from a file or stdin, never argv).
- **DPoP** (RFC 9449): verify a DPoP proof (`typ: dpop+jwt`) against its
  embedded `jwk`, check `htm`, `htu`, `iat` and `ath`, and that an access
  token's `cnf.jkt` is the proof key's thumbprint.
- **mTLS-bound tokens** (RFC 8705): check `cnf.x5t#S256` against a client
  certificate.

## Gateway profiles (a possible v0.3.0)

Identity-aware proxies sign assertions with their own key-distribution
conventions. Profiles would know where the keys are and what to expect:

- **Cloudflare Access**: `Cf-Access-Jwt-Assertion`, keys at
  `https://TEAM.cloudflareaccess.com/cdn-cgi/access/certs`, `aud` the
  application's AUD tag.
- **Google IAP**: `x-goog-iap-jwt-assertion`, ES256 keys from Google's
  published key set, `aud` `/projects/NUMBER/...`.
- **AWS ALB**: `x-amzn-oidc-data`, signed with ES256 and keys fetched one
  per `kid` from a regional URL as PEM rather than a JWK Set; its tokens
  carry base64 padding, so this needs a `--lenient-base64` that the
  strict parser otherwise refuses.

## JWE decryption

Future work, but not near future.

Decrypt compact JWEs given a private key or shared secret: RSA-OAEP,
ECDH-ES (with key wrap), AES key wrap, direct, and AES-GCM and
AES-CBC-HMAC content encryption. Today a JWE's protected header is shown
and the rest is reported as encrypted. Decrypted claims would need the
same care as secrets in output.

Nested JWTs (signed, then encrypted, with `cty: JWT`) would then be
decrypted and the inner JWS verified. `zip: DEF` needs decompressing with a
cap on the output size.

## JWE encryption

Uncertain to support. Decryption is enough to debug a token someone else
made; encrypting has fewer uses at a command line.

## SD-JWT

Selective Disclosure for JWTs (SD-JWT) and SD-JWT VCs: split the `~`
separated disclosures, decode each, match their digests to `_sd` arrays,
show which claims are disclosed, and verify a key binding JWT (`kb+jwt`).
Today the issuer-signed JWT decodes, and `typ` values are recognized.

## HAR files

Read HTTP Archive files from browser developer tools: the tokens in each
request and response, labelled by URL and header, with the cookie checks
`jwt extract` already makes. HAR files hold every cookie and header of a
session, so this needs the same never-print-what-is-not-a-JWT rule.

## `jwt cert fetch`

Fetch a server's certificate chain over TLS and show it as `jwt cert show`
does, for comparing with `x5c` or pinning. This makes a network connection
to a host the user names, so it would follow the rules of the existing
fetches: an explicit command, a timeout, and nothing followed automatically.

## Standard Webhooks

`jwt hmac` could add a preset for the Standard Webhooks specification
(`webhook-id`, `webhook-timestamp`, `webhook-signature: v1,BASE64`, with a
`whsec_` base64 secret); `--diagnose` already notices a secret in that form.

## Shell completion

- **Mutually exclusive options**: the conflict checks (`noneWith`, `needs`)
  run after parsing, so completion cannot see them. Declaring them beside
  the options would let zsh stop offering `--json` after `--jsonc`, and the
  checks and help would share one source.

## SBOM dependency graph

`jwt version --sbom` lists every module linked in, from the build
information in the binary, which records no graph: each is a dependency of
`jwt`. The release workflow could add the graph from `go mod graph`, but
then the release SBOMs would no longer be what the binaries print.
SPDX 3 and CycloneDX 1.7 are not needed yet; 2.3 and 1.6 are what more
tools read.
