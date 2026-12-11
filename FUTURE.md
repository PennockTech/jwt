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

Decrypt compact JWEs given a private key or shared secret: RSA-OAEP,
ECDH-ES (with key wrap), AES key wrap, direct, and AES-GCM and
AES-CBC-HMAC content encryption. Today a JWE's protected header is shown
and the rest is reported as encrypted. Decrypted claims would need the
same care as secrets in output.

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

- **fish**: a third generator over the same model (`internal/cli/complete.go`),
  about 80 lines.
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
