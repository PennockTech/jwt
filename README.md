# jwt

A command-line tool to decode, verify and sign JSON Web Tokens, with
current algorithms:

- ML-DSA (RFC 9964)
- Ed25519 and Ed448 (RFC 9864)
- ES256K
- the classical RS, PS, ES and HS families
- SLH-DSA, from its Internet-Draft

It also reads NATS JWTs.

When stdout is a terminal, its output is JSONC: the JSON exactly as it
appeared in the token, with `//` comments that explain it. Timestamps get a
human-readable time in a comment; the number itself is never changed.

```jsonc
// signature VERIFIED: alg ML-DSA-65 with kid="Suiu29…" ML-DSA-65 public key from key.jwk
// strength: post-quantum: ML-DSA-65, NIST category 3 (FIPS 204)
// claims OK
// JOSE header
{
  "alg": "ML-DSA-65",  // ML-DSA, RFC 9964
  "kid": "Suiu29qbfuaBaR4Ats-c6XQBePB_OpAxAwcTR_0KXVM"  // verified with ML-DSA-65 public key from key.jwk
}
// JWT claims
{
  "iss": "https://issuer.example",
  "iat": 1765340227,  // 2025-12-10T04:17:07Z (1y ago)
  "exp": 1796890000,  // 2026-12-10T08:06:40Z (in 2h)
  "aud": "api"
}
```

An expired token's `exp` would instead read
`// 2011-03-22T18:43:00Z (15y ago) EXPIRED`, and the result would be
`claims INVALID`.

When stdout is not a terminal, the output is plain JSON (one document for
the header, then one for the payload, which `jq` reads as a stream), and the
warnings go to stderr. Use `--jsonc` or `--json` to choose either way.

## Install

The tool needs Go 1.27 or later.

```bash
go install go.pennock.tech/jwt/cmd/jwt@latest
```

To also erase secrets from memory after use (Linux on amd64 or arm64; see
[Secrets](#secrets)):

```bash
GOEXPERIMENT=runtimesecret go install go.pennock.tech/jwt/cmd/jwt@latest
```

From a checkout, `make release` builds that way.

Each GitHub release has binaries built that way for Linux, macOS and
Windows on amd64 and arm64, with a `SHA256SUMS` file and signed SLSA build
provenance. To check that an archive was built by this repository's release
workflow:

```bash
gh attestation verify jwt_1.2.0_linux_amd64.tar.gz --repo PennockTech/jwt
```

Offline, add `--bundle jwt_1.2.0.sigstore.json` (from the same release).

## Quick start

```bash
jwt "$TOKEN"                       # decode (never verifies; says so)
pbpaste | jwt                      # a token on stdin
jwt @token.txt                     # a token in a file
jwt --env ACCESS_TOKEN             # a token in an environment variable
jwt --creds user.creds             # the JWT block of a NATS creds file

jwt verify --key issuer.pem @token.txt
jwt verify --issuer https://accounts.example.com --aud my-client @id_token
jwt verify --jwks https://idp.example/jwks.json -q @token && echo good
jwt verify --secret-file hs.key @token

jwt keygen --alg ML-DSA-65 --out key.jwk --public-out key.pub.jwk
echo '{"sub":"alice"}' | jwt sign --key key.jwk --iat --exp 1h

jwt jwks show --issuer https://accounts.example.com
jwt jwk thumbprint key.pub.jwk
jwt jwk convert --format pem key.pub.jwk
jwt b64u -d <<< 'eyJhbGciOiJFZDI1NTE5In0'
```

A bare token argument implies `decode`. With no arguments, `jwt` reads stdin
unless stdin is a terminal.

## Secrets

**Keep tokens and secrets out of argv where you can.** Other users can read a
command line with `ps(1)`. Prefer `-` (stdin), `@FILE` or `--env VAR`. HMAC
secrets come only from files and the environment: `--key` (an `oct` JWK),
`--secret-file` or `--secret-env`.

How `jwt` treats secrets in its messages:

- **Command-line values are echoed freely**, since they are already on your
  screen and in your shell history. The exception is anything that looks
  like private key material: an nkey seed (even mistyped, or run into
  other text as in `SEED=SU…`), PEM private-key armour, a creds file, a JWK
  with private members, or base64 of a DER private key. That is refused
  without being shown, wherever it is typed (an operand or any option's
  value), with a reminder that it is now in your shell history. A word that
  `jwt` does not know (a sub-command, help topic, role or algorithm) is
  echoed only if it is a plain word, not a pasted token or key.
- **Values read from a file, an environment variable or stdin are never
  echoed** if they could be secret. Errors about a malformed key or secret
  give a position, not the offending bytes.
- `--secret-env` and `--env` take a variable's name. A value that is not a
  valid name might be the secret itself, so it is not shown. Nor is the
  name given to `--secret-file` when that file cannot be read.
- A test plants secrets of every kind in files, variables and arguments,
  runs the commands over them, and fails if any 12-character run of a
  secret appears in the output.
- A string in a token that looks like private key material gets a
  `WARNING:` comment.
- `jwks show` redacts private members (`"d": "<redacted: 32 bytes>"`) unless
  `--show-private` is given. It takes only a JWK Set; for one key, use
  `jwk public`.
- HMAC keys have no thumbprint: it would be an unsalted hash of the secret.
- URLs with a user name or password are refused. A URL or file name that
  looks like `user:pass@host` is not shown in messages.
- `--out` files are created mode 0600, and never overwrite a file.
- `sign` refuses a payload or `--header-file` that holds private key
  material (a private JWK at any depth, a seed, a creds file, PEM private
  key armour), since a token is made to be passed around. If that really is
  what you want, for a test, `--dangerous-embed-private` allows it, with a
  warning.

`jwt help secrets` gives these rules in brief.

Secrets in memory are erased where Go allows it. Every command runs under
`runtime/secret`, which erases the registers, stack and heap memory used
while handling seeds, private keys, HMAC secrets and creds files. Clearing
buffers by hand misses the copies made by string conversions, decoders and
libraries; `runtime/secret` covers those too. This needs:

- a build with `GOEXPERIMENT=runtimesecret`. `make release` does this.
  `go.mod` cannot set an experiment, so a plain `go install` builds
  without it.
- Linux on amd64 or arm64. Elsewhere the code runs unchanged, and nothing
  is erased.

`jwt version` says whether the build erases memory (`jwt version --json`:
`.features.memory_erasure`). Either way this is
best-effort hygiene, shortening how long a secret could reach swap or a
core dump. It is no substitute for keeping secrets out of output.

Text from tokens, files and servers can hold terminal control sequences.
Messages, JSONC comments and JSON strings show control characters, C1
controls and bidirectional formatting characters as escapes. In JSON
strings that is a `\uXXXX` escape, so the value is unchanged.

## Commands

| Command | |
|---|---|
| `decode` (`show`) | Show the header and payload, annotated. Never verifies. JWEs show their header only. |
| `verify` | Check the signature, then the claims. The token is still shown on failure, under the verdict; `-q` shows nothing but errors. |
| `sign` | Sign a payload from a file or stdin; print the compact token. |
| `keygen` | Generate a key for any signing algorithm, as a JWK or PEM. |
| `jwk thumbprint\|public\|convert` | RFC 7638 thumbprints; strip private material; convert between PEM and JWK. |
| `jwks [show]` | Show a JWK Set from a file, a URL or an issuer, with each key annotated. |
| `nkey gen\|public\|inspect\|export\|import` | NATS nkeys: generate, derive public keys and IDs, describe, and convert to and from JWK or PEM. |
| `base64url` (`b64u`) | Encode or decode base64url (with `--std`, `--pad` and `--pem` for the other dialects). |
| `version [--json]` | The version, and whether this build erases secrets from memory. `--json` (`-j`) is for tools: see below. |
| `help [COMMAND\|TOPIC]` | A command's options (as `COMMAND -h`), or a topic: `exit-codes`, `input`, `secrets`, `skill`; `jwt help topics` lists them. |

`jwt version --json` describes the build for tools that manage installs:

- `name` (`jwt`) and `module` (`go.pennock.tech/jwt`);
- `version` (a module version such as `v1.2.0`, or `(devel)`), and `vcs`
  (`revision`, `time`, `modified`) when the build recorded them;
- `go`, `os` and `arch`;
- `features`: optional capabilities of this build, as booleans. Today the
  only one is `memory_erasure`. A feature absent from the list is absent
  from the build;
- `commands`, `help_topics`, `nkey_algorithms`, and `algorithms`, each with
  its `family`, `status` (`standard`, `deprecated`, `draft` or `private`)
  and whether `sign` accepts it (`sign`; `keygen` makes keys for those
  that are `standard` or `draft`);
- `exit_codes`, each with its `code` and `meaning`.

`schema` is the format's version, now 1. New members can appear without a
change to it; removing a member or changing its meaning increments it.

```bash
jwt version --json | jq -e '.schema == 1 and .features.memory_erasure'
```

`jwt help skill` prints an [Agent Skill](https://agentskills.io) (`SKILL.md`)
that teaches an AI agent to use `jwt` safely: judge by the exit code,
never treat `decode` as verification, keep secrets off the command line.
Save it in your agent's skills directory as `jwt/SKILL.md`, and regenerate
it after upgrading.

Options follow getopt conventions:

- Long options take two dashes: `--key FILE` or `--key=FILE`. A single-dash
  `-key` means `-k ey`.
- Single-letter options stack: `-qk FILE` is `-q -k FILE`, and `-kFILE` is
  `-k FILE`.
- Options may come after operands. `--` ends the options, and `-` means
  stdin.
- `-h`, `--help` or `jwt help COMMAND` lists a command's options.
  `jwt help topics` lists the other help topics: exit codes, token input,
  secrets, and an Agent Skill.
- An option value may not be empty, and an option that is not marked
  repeatable may be given only once: `--iss a --iss b` is an error, not
  "the last one wins".
- Files and stdin are read up to 64 MiB; larger input is an error, never
  silently truncated.
- Several keys from `jwk public`, `jwk convert` or `nkey export` are written
  as one JWK Set, or with `--format pem` as PEM blocks one after another.

These display options apply to `decode` and `verify`:

- `-H` hides the header.
- `--envelope` prints one `{"header":…,"payload":…}` object.
- `--raw` prints the exact decoded bytes. On a terminal, control characters
  are shown as escapes.
- `--tz local|Zone` shows times in another zone.
- `--time-field /json/pointer` marks more fields as timestamps.

## Verification

### Keys

| Flag | Key source |
|---|---|
| `--key FILE` | A JWK, a JWK Set, PEM (public key, private key or certificate) or DER. |
| `--secret-file FILE`, `--secret-env VAR` | An HMAC secret. Add `--secret-encoding base64\|base64url\|hex` if it is encoded. A public key, certificate or public nkey is refused as a secret (exit 7): anyone could forge with it, as in the algorithm-confusion attack. `--dangerous-public-key-secret` allows it, to test that attack. |
| `--jwks URL\|FILE` | A JWK Set. |
| `--issuer URL` | OpenID Connect Discovery, with RFC 8414 as a fallback. The metadata's `issuer` must equal the URL exactly, and the token's `iss` must match it. |
| `--issuer-from-token` | Discovery driven by the token's own `iss`. This shows only that the issuer named in the token signed it: the output says so in capitals, and a good signature exits 8, not 0, unless `--iss` pins the issuer. With `--iss`, a token naming another issuer is refused before anything is fetched. |
| *(nothing)* | Works for NATS JWTs only (see below). |

Fetches are https only (`--insecure-http` overrides) and capped at 1 MiB.
Responses are cached under the user cache directory (`jwt/`). The cache
honours Cache-Control, and revalidates with ETag and Last-Modified.
`--no-cache` bypasses it.

The cache keeps a response for at most 24 hours, whatever its max-age. It
keeps only responses fetched over https at every hop: a response reached by
a redirect to plain http under `--insecure-http` is never cached. The cache
directory must be a real directory (not a symlink) and, on Unix, owned by
you and inaccessible to anyone else; otherwise it is not used.

If a token's `kid` is missing from a cached key set, the set is refetched
once, which handles key rotation.

`jku` and `x5u` are never followed.

HMAC (`oct`) keys in a key set, whether from `--jwks` or fetched, are
skipped with a note: a key set is public, so it cannot hold a secret. Give
HMAC keys with `--key`, `--secret-file` or `--secret-env`.

### Rules

- **Allowed algorithms come from the key, never from the header.** An RSA key
  cannot verify `HS256`, `none` is refused (`--allow-none` overrides), and
  `--alg` can only narrow the set further.
- **Strict encoding.** base64url must be unpadded and canonical. ECDSA
  signatures must be raw R‖S of the exact length. Duplicate member names are
  refused.
- **Key selection.** Keys are chosen by `kid` (`--kid` overrides). A JWK's
  `alg`, `use` and `key_ops` are respected.
- **`crit`.**
  - Names the tool does not implement are refused (`--ignore-unknown-crit`
    overrides).
  - `b64: false` (RFC 7797) is unsupported.
- **Minimum strength.** Weak keys are refused unless `--allow-weak-crypto` is
  given. Today that means RSA under 2048 bits, and HMAC secrets shorter than
  their hash. RSA-2048 and the 256-bit curves (P-256, secp256k1, Ed25519)
  are acceptable for now, but are tagged so that they can be reclassified
  with a one-line change.
- **The `strength:` line states no bit-security figure.** Such figures for
  asymmetric algorithms depend on the best known attack, and those improve:
  the long-assumed n/2-bit estimate for elliptic curves is now in doubt. The
  line says instead what does not date: `quantum-vulnerable` (RSA and
  elliptic curves, which a large quantum computer breaks), `post-quantum`
  with the NIST category that FIPS 204 or 205 assigns, or `symmetric`, then
  the algorithm and its parameters. For example,
  `quantum-vulnerable: Ed25519 elliptic curve`.
- **Claims are checked after the signature.**
  - `exp` and `nbf` are checked with `--leeway` (default 0) and
    `--ignore-exp`.
  - `--aud`, `--iss`, `--sub` and `--typ` set expectations (`--typ` follows
    RFC 9068, e.g. `at+jwt`).
  - `--require CLAIM` demands a claim's presence.
  - `aud` must be a string or an array of strings; `null` matches nothing.
  - A payload that is not a JSON object (such as the RFC 9964 examples) is a
    JWS but not a JWT: it verifies with a `NO CLAIMS CHECKED` warning, unless
    claims were expected. A payload that starts like an object but is not
    valid JSON fails.
- **`--diagnose`.** After a failure, this retries likely mistakes and reports
  any that would have verified. It never accepts the token. It tries:
  - the other ML-DSA context;
  - an HMAC secret without its trailing newline, or decoded from
    base64/hex;
  - ignoring the `kid`;
  - allowing a weak key.

Problems found anywhere appear as comments with a capitalised prefix:
`WARNING:`, `WEAK:`, `EXPIRED`, `NOT YET VALID`, `DUPLICATE:`, `DEPRECATED:`,
`DRAFT:`, `INVALID:` and `DIAGNOSIS:`.

### Exit codes

| Code | Meaning |
|---|---|
| 0 | OK: for verify, the signature verified against a key you chose, and the claims are valid |
| 2 | Malformed token or input |
| 3 | The signature did not verify |
| 4 | The claims are invalid (expired, wrong audience, …) |
| 5 | No usable key, or loading or fetching a key failed |
| 6 | Unsupported (JWE, unknown algorithm, …) |
| 7 | Refused by policy (weak key, unknown `crit`, `none`, draft algorithm) |
| 8 | The signature verified, but against a key the token itself chose (`--issuer-from-token`, NATS without `--issuer-nkey`); pin the issuer for 0 |
| 64 | Usage error (`EX_USAGE`) |
| 74 | Writing the output failed (`EX_IOERR`), including an `--out` file that already exists |

1 is never used: too many things exit 1 for no particular reason. With
several tokens, the exit code is the first failure's, except that 8 gives
way to any other failure: a forged token in a batch never exits 8.
`jwt help exit-codes`
prints this table.

## Signing

The payload comes from a file or stdin, and is signed exactly as given.

- **Payload.** It must be one JSON object, unless `--any-payload` is given.
  - `--iat`, `--exp DUR|TIME` and `--nbf DUR|TIME` set just those members.
    Durations look like `1h`, `-5m`, `30d` or `2w`; times are RFC 3339 or
    epoch seconds.
  - Other values are left untouched. For example, `1.50` stays `1.50`.
  - There is deliberately no syntax for building claims.
- **Header.**
  - `alg` comes from `--alg`, else the JWK's `alg`, else the natural choice
    for the key type (`Ed25519`, not the deprecated `EdDSA`).
  - `kid` comes from the JWK's `kid`, else its RFC 7638 thumbprint. HMAC keys
    never get a default `kid`, since a thumbprint would be a hash of the
    secret.
  - `typ` defaults to `JWT`.
  - `--header-file` adds more members.
- **No private keys in tokens.** A payload or header file that holds private
  key material is refused (exit 7) unless `--dangerous-embed-private` is
  given.
- **Signing behaviour.**
  - ML-DSA signing is hedged by default; `--deterministic` gives
    reproducible output. The tests reproduce the RFC 9964 and RFC 8037
    tokens byte for byte.
  - Every token is verified before it is printed.

`keygen` writes new files with mode 0600 and never overwrites an existing
file.

## Algorithms

| alg | Status |
|---|---|
| `ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87` | RFC 9964 (key type `AKP`) |
| `Ed25519`, `Ed448` | RFC 9864 |
| `ES256`, `ES384`, `ES512` | RFC 7518 |
| `ES256K` | RFC 8812 |
| `PS256`, `PS384`, `PS512` | RFC 7518 |
| `RS256`, `RS384`, `RS512` | RFC 7518 |
| `HS256`, `HS384`, `HS512` | RFC 7518 |
| `EdDSA` | Deprecated by RFC 9864; verified, with a warning |
| `SLH-DSA-SHA2-128s`, `SLH-DSA-SHAKE-128s` | **Draft**: draft-ietf-cose-sphincs-plus-11. Accepted with a `DRAFT:` note; `--no-draft-algs` refuses them. Unlike ML-DSA, `priv` is the full 64-byte key, not a seed. |
| `ed25519-nkey`, `ed25519` | NATS (v2 and legacy v1). The names are matched case-insensitively. |
| `none` | Only with `--allow-none` |

JWE tokens are recognised and their header is shown, but they are not
decrypted.

## NATS

NATS JWTs are recognised by their `nats` claims object. `decode` then
annotates nkeys (role, algorithm and ID) and NATS timestamps. If a seed or
private key appears inside a token, it gets a loud warning.

`verify` needs no key source for NATS JWTs:

- **Ed25519 tokens.** The `iss` is itself the public key.
- **v1 tokens.** These come from nats-io/jwt before v2: alg `ed25519` over
  v1 claims, which have a top-level `type`. Their signature covers only the
  payload segment, not `header.payload`, so the header is not protected; the
  output warns about this, and `--typ` is refused because there is no
  signed `typ` to check. The alg `ed25519` over version 2 claims is an
  ordinary v2 token, as nats-io/jwt treats it. The v1 rule applies only to
  NATS issuer keys, never to keys given with `--key` and never to the RFC 9864
  alg `Ed25519`, so it cannot strip the header's protection from an ordinary
  token.
- **ML-DSA tokens.**
  - The `iss` is a hash ID, so the full key comes from the token itself: an
    operator's or account's `public_key`, or an authorization request's
    `server_id.public_key`.
  - Otherwise it comes from `--issuer-nkey NKEY|FILE` or `--issuer-nkey-seed FILE`.
  - Either way, the key must hash to `iss`.
  - A token is self-verifying only where nats-io/jwt allows it: an operator
    signed by itself, an account signed by its own key, and an authorization
    request signed by its server. A user JWT never carries its issuer's key.

When the key came from the token itself (every Ed25519 token, and the
self-verifying ML-DSA cases), a good signature shows only that `iss` signed
the token, not that `iss` is anyone you trust. `verify` then exits 8, not 0,
and says so. Pin the issuer with `--iss`, `--issuer-nkey` or
`--issuer-nkey-seed` for exit 0.

`verify` also applies the nats-io/jwt v2.9.0 binding rules:

- The issuer's role must suit the claim type. Operators issue operator and
  account JWTs; accounts (or their operator) issue activations; accounts
  issue users and authorization responses; servers issue authorization
  requests. A user that issues its own JWT is refused.
- An account's signing keys must not include the account's own key. A
  post-quantum signing key must be a valid account key, and a classical
  issuer cannot sign an account whose signing keys are post-quantum.
- An operator's post-quantum signing keys must be valid operator keys, and
  a classical operator cannot have them.
- An `iss` holding a seed or private key is refused, and never shown.

`--issuer-nkey NKEY|FILE` gives an issuer's public nkey.
`--issuer-nkey-seed FILE` reads an nkey seed, such as an nsc `.nk` file, and
uses only the public key derived from it. The seed is never printed, and a
seed given on the command line is refused. Either option also works for
Ed25519 tokens, where the key must equal `iss`. A creds file holds the
user's seed, not its issuer's, and the error says so.

`jwt nkey` covers what `nk` is usually needed for:

```bash
jwt nkey gen account --alg ML-DSA-44 --out account.nk --public-out account.pub
jwt nkey public account.nk          # full public key
jwt nkey public --id account.nk     # the ID that iss and sub hold
jwt nkey inspect account.nk         # kind, role, algorithm, keys, JWK thumbprint
jwt nkey export --private --out account.jwk account.nk   # usable with jwt sign
jwt nkey import --role account --private account.jwk # back to a seed
```

Roles are operator, account, user, server, cluster and curve. Signing keys
are Ed25519 or ML-DSA-44/65/87; curve keys are X25519 or X-Wing+ML-DSA-44,
and are not exported. A seed or private key is read only from a file or
stdin, never from the command line. Only `gen`, `export --private` and
`import --private` print one.

This proves who signed a token, not that the signer is trusted: the output
says so. The identity binding and claims version rules of nats-io/jwt v2.9.0
are reported as `NATS:` claim failures. `nsc` and nats-server remain authoritative.

**ML-DSA context.** RFC 9964 requires the empty FIPS 204 context. The
nats-io/jwt v2.9.0 library signs with `"NATS jwt v2"` instead, so by default
those tokens fail, with a hint. `--nats-mldsa-context` (or the general
`--mldsa-context STRING`) accepts them. A context is never applied
implicitly.

## Development

```bash
go test ./...
make test-secret    # again with GOEXPERIMENT=runtimesecret, as release builds use
golangci-lint run
```

`testdata/corpus/` holds test vectors, with their provenance and licences in
its README:

- the RFC 7515, 7519, 8037 and 9964 examples;
- the JOSE Cookbook;
- the SLH-DSA draft's vectors;
- the nats-io/jwt and nkeys post-quantum vectors.

CI also verifies the corpus, and a token from `jwt sign` for every
algorithm, with Python's `cryptography` as an independent implementation
(`testdata/corpus/gen/`).

The GitHub Actions in this repository are pinned by commit hash:

- `pinact run -u --min-age 7` updates them.
- `zizmor` audits the workflows (CI runs it too).

### Releasing

Push a `vMAJOR.MINOR.PATCH` tag (optionally with `-PRERELEASE`) on a commit
that is on `main`. The release workflow (`.github/workflows/release.yaml`):

1. checks the tag's form and that its commit is on `main`;
2. runs the tests with `GOEXPERIMENT=runtimesecret`;
3. builds the archives, checking that the binary reports the tag as its
   version, from a clean tree, and that memory erasure is on;
4. signs SLSA build provenance for the archives (`actions/attest`);
5. creates a **draft** release with the archives, `SHA256SUMS`, the
   provenance bundle and generated notes.

Each of three jobs holds only the credentials it needs. The tests and the
build, which run the repository's code and its dependencies, have read-only
access. The provenance job can mint an OIDC token and store attestations,
and the release job can write releases; neither runs the repository's code.
They pass the archives on as workflow artifacts, checked against
`SHA256SUMS` at each step. Artifact attestations need the repository to be
public (or on GitHub Enterprise Cloud).

Review the draft, then publish it. The repository should have immutable
releases enabled (Settings → General → Releases): once a release is
published, its tag and assets cannot be changed or replaced, which is why
the workflow stops at a draft.

## Licence

Copyright 2026 Pennock Tech, LLC.

Licensed under the [Apache License, Version 2.0](LICENSE). Test vectors under
`testdata/corpus/` keep their own terms, recorded in that directory's README.
