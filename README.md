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

Problems are flagged in comments with a capitalised prefix: `WARNING:`,
`WEAK:`, `EXPIRED`, `NOT YET VALID`, `DUPLICATE:`, `DEPRECATED:`, `DRAFT:`,
`INVALID:` and `DIAGNOSIS:`. An expired token's `exp` would read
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

Each GitHub release has binaries for Linux, macOS and Windows on amd64 and
arm64, with a `SHA256SUMS` file and signed SLSA build provenance. To check
that an archive was built by this repository's release workflow:

```bash
gh attestation verify jwt_1.2.0_linux_amd64.tar.gz --repo PennockTech/jwt
```

Offline, add `--bundle jwt_1.2.0.sigstore.json` (from the same release).

Release binaries erase secrets from memory after use, on Linux. A plain
`go install` does not; see [Memory erasure](#memory-erasure) to build with it.

### Shell completion

`jwt completion zsh`, `jwt completion bash` and `jwt completion fish` write
completion scripts.
Each script is generated containing every command, option and value list,
so pressing TAB never runs `jwt`: nothing on the command line reaches
another process, and completion never touches the network.

zsh gets native completion, with a description for every option and
value: put the script on `$fpath` as `_jwt` before `compinit` runs, or
load it into a running shell.

```bash
jwt completion zsh > ~/.zfunc/_jwt         # with fpath=(~/.zfunc $fpath)
source <(jwt completion zsh)              # or, for this shell only
```

Each kind of value completes through a function `_jwt_type_TAG` (such as
`_jwt_type_key_files`), defined only if it is not defined already, so you
can replace one. While a kind completes, the argument field of the
completion context is its tag, so `zstyle` can tell kinds apart:

```zsh
zstyle ':completion:*:*:jwt*:key-files:*' file-patterns \
    '*.(pem|jwk|json|der|key)(-.):key-files:key\ file *(-/):directories'
```

URLs complete through zsh's own `_urls`, so its `urls` style works: a
directory laid out as `https/HOST/PATH` (empty files and directories) gives
hosts and paths, and `bookmark/NAME` files holding a URL give
`bookmark:NAME`. Without the style, URLs complete as `https://` (and
`http://` after `--insecure-http`) and then host names. The URL kinds are
`issuer-urls` (`--issuer`), `jwks-sources` (`--jwks`, `jwks show`) and
`token-urls` (`-u`), so each can have its own list:

```zsh
zstyle ':completion:*:*:jwt*:issuer-urls:*' urls ~/.zsh/urls/issuers
```

bash needs version 4.2 or later (macOS's `/bin/bash` is older; its default
shell is zsh):

```bash
jwt completion bash > ~/.local/share/bash-completion/completions/jwt
```

fish shows a description beside every option and value. Put the script
where fish looks for completions, or load it into a running shell:

```fish
jwt completion fish > ~/.config/fish/completions/jwt.fish
jwt completion fish | source              # or, for this shell only
```

As with zsh, each kind of value completes through a function
`__jwt_type_TAG` (such as `__jwt_type_kids`), defined only if it is not
defined already: define your own in `config.fish` to replace one. It is
given the word being completed and a prefix to put before each match, and
prints one match per line, with an optional tab and description:

```fish
function __jwt_type_kids
    for kid in signing-2026 signing-2025
        printf '%s%s\t%s\n' $argv[2] $kid 'key ID'
    end
end
```

fish keeps no URL database, so in bash and fish URLs complete as
`https://` (and `http://` after `--insecure-http`).

Token arguments complete as their forms: `-` for stdin, or `@` then a file
name; after `-f` or `--creds`, plain file names. Commands that take a file
(`cert show`, `jwk`, `hmac` and so on) complete plain file names, where `@`
has no meaning.

## Quick start

```bash
jwt show "$TOKEN"                  # decode (never verifies; says so)
pbpaste | jwt show                 # a token on stdin
jwt show @token.txt                # a token in a file
jwt show --env ACCESS_TOKEN        # a token in an environment variable
jwt show --creds user.creds        # the JWT block of a NATS creds file

jwt verify --key issuer.pem @token.txt
jwt verify --issuer https://accounts.example.com --aud my-client @id_token
jwt verify --jwks https://idp.example/jwks.json -q @token && echo good
jwt verify --secret-file hs.key @token

jwt keygen --alg ML-DSA-65 --out key.jwk --public-out key.pub.jwk
echo '{"sub":"alice"}' | jwt sign --key key.jwk --iat --exp 1h

jwt verify --ca roots.pem --ca-name api.example.com @token   # x5c chains
jwt verify --key issuer.pem --at 2026-12-01T09:00:00Z @token  # valid then?

curl -sv https://api.example/ 2>&1 | jwt extract   # find the tokens in any text
jwt show --extract headers.txt                     # ... and show each
jwt diff @before.jwt @after.jwt                    # what changed, by path
jwt cert show chain.pem                            # x5t, x5t#S256, pins, thumbprint
jwt time 1796947200 -2h                            # epoch <-> RFC 3339
jwt hmac --github --secret-file hook.key --expect "$SIG" body.json

jwt jwks show --issuer https://accounts.example.com
jwt jwk thumbprint key.pub.jwk
jwt jwk convert --format pem key.pub.jwk
jwt b64u -d <<< 'eyJhbGciOiJFZDI1NTE5In0'
```

`show` is an alias of `decode`. A command is always needed: `jwt TOKEN`
alone is an error, so that a token can never be mistaken for a command.

**Keep tokens off the command line where you can:** other users can read it
with `ps(1)`. Prefer `-` (stdin), `@FILE` or `--env VAR`. Secrets (HMAC keys,
private keys, seeds) are never accepted there at all. See
[Secrets](#secrets).

## Commands

| Command | |
|---|---|
| `decode` (`show`) | Show the header and payload, annotated. Never verifies. JWEs show their header only. |
| `verify` | Check the signature, then the claims. The token is still shown on failure, under the verdict; `-q` shows nothing but errors. |
| `diff` | Compare two tokens member by member, with the path to each difference. |
| `extract` | Find the tokens in HTTP headers, cookies, curl output, URLs or JSON. |
| `sign` | Sign a payload from a file or stdin; print the compact token. |
| `keygen` | Generate a key for any signing algorithm, as a JWK or PEM. |
| `jwk thumbprint\|public\|convert` | RFC 7638 thumbprints; strip private material; convert between PEM and JWK. |
| `jwks show` | Show a JWK Set from a file, a URL or an issuer, with each key annotated. |
| `nkey gen\|public\|inspect\|export\|import` | NATS nkeys: generate, derive public keys and IDs, describe, and convert to and from JWK or PEM. |
| `acme keyauth` | ACME (RFC 8555): a challenge token's key authorization, and its http-01, dns-01 and tls-alpn-01 values. Requests are checked by `verify --profile=acme`. |
| `cert show` | Show certificates (PEM, DER, or the x5c of a JWK, JWK Set or token) with their JOSE thumbprints and pins. |
| `time` | Convert times: epoch seconds, RFC 3339, durations from now. |
| `hmac` | Compute or check an HMAC, as webhooks use; presets for GitHub, Stripe and Slack. |
| `base64url` (`b64u`) | Encode or decode base64url (with `--std`, `--pad` and `--pem` for the other dialects). |
| `completion zsh\|bash\|fish` | Write a shell completion script; see [Shell completion](#shell-completion). |
| `version [--json \| --sbom FORMAT]` | The version, and whether this build erases secrets from memory; `--json` for tools; `--sbom cyclonedx` or `spdx` for an SBOM. |
| `help [COMMAND\|TOPIC]` | A command's options (as `COMMAND -h`), or a topic. |

`jwt help topics` lists the help topics: `algorithms` (each one, its status,
and whether jwt signs with it), `exit-codes`, `input` (every way to give a
token), `secrets`, and `skill`.

Options follow getopt conventions. Long options take two dashes
(`--key FILE` or `--key=FILE`; `-key` means `-k ey`), single-letter options
stack (`-qk FILE`),
options may come after operands, and `--` ends them. An option that is not
marked repeatable may be given only once: `--iss a --iss b` is an error, not
"the last one wins". Options that can work together do (`--envelope -H`
gives an envelope with only the payload); an option that the others would
make meaningless is an error rather than silently ignored (`--raw --json`,
`verify -q --jsonc`, `--no-cache` with nothing fetched). Commands with
sub-commands always need one: `jwt cert show FILE`, `jwt jwks show URL`.
`@FILE` is a form of token argument (`decode`, `verify`, `diff`); every
other file name is given plainly.

`decode` and `verify` share display options: `-H` hides the header,
`--envelope` prints one `{"header":…,"payload":…}` object, `--raw` prints the
exact decoded bytes, `--tz local|Zone` shows times in another zone,
`--time-field /json/pointer` marks more fields as timestamps, `--at TIME`
judges times as at another moment (was the token valid when the request
failed?), and `--extract` finds the tokens in any text.

## Verifying

`verify` needs a key source:

| Flag | Key source |
|---|---|
| `--key FILE` | A JWK, a JWK Set, PEM (public key, private key or certificate) or DER. |
| `--secret-file FILE`, `--secret-env VAR` | An HMAC secret. Add `--secret-encoding base64\|base64url\|hex` if it is encoded. |
| `--jwks URL\|FILE` | A JWK Set. |
| `--issuer URL` | OpenID Connect Discovery, with RFC 8414 as a fallback. The metadata's `issuer` must be the URL given, and the token's `iss` must match the metadata's `issuer` exactly. Spellings that fetch the same metadata (a trailing `/`, the case of the scheme or host, a default port) are accepted with a note on stderr, and the metadata's spelling is the one used; any other difference is refused. |
| `--issuer-from-token` | Discovery driven by the token's own `iss`, which must equal the metadata's `issuer` exactly, with no respelling. This shows only that the issuer named in the token signed it: a good signature exits 8, not 0, unless `--iss` pins the issuer; then a token naming another issuer is refused before anything is fetched. Unpinned, the token chooses the host, so loopback, private, link-local and other non-public addresses are refused, both as written in each URL (redirects and `jwks_uri` included) and once a name resolves (behind a proxy, only as written); `--allow-private-hosts` allows them. |
| `--ca FILE` | Trust anchors (PEM) for the token's `x5c` chain: the chain must lead to one, at the token time, and the leaf certificate's key verifies. `--ca-name NAME` requires the leaf to be for a DNS name, IP address, URI (a SPIFFE ID, say) or email address. `x5t` and `x5t#S256` must match the leaf. |
| *(nothing)* | Works for NATS JWTs only (see [NATS](#nats)). |

The rules:

- **Allowed algorithms come from the key, never from the header.** An RSA key
  cannot verify `HS256`, `none` is refused (`--allow-none` overrides), and
  `--alg` can only narrow the set further.
- **Strict encoding.** base64url must be unpadded and canonical, ECDSA
  signatures raw R‖S of the exact length, and member names unique.
- **Key selection.** Keys are chosen by `kid` (`--kid` overrides). A JWK's
  `alg`, `use` and `key_ops` are respected.
- **`crit`.** Names the tool does not implement are refused
  (`--ignore-unknown-crit` overrides). `b64: false` (RFC 7797) is
  unsupported.
- **Minimum strength.** Weak keys are refused unless `--allow-weak-crypto` is
  given: today, RSA under 2048 bits and HMAC secrets shorter than their hash.
- **Claims are checked after the signature.** `exp`, `nbf` and `iat` honour
  `--leeway` (default 0, never negative); a token issued later than now
  plus the leeway is refused, and `--ignore-exp` skips only `exp`. `--aud`,
  `--iss`, `--sub`, `--jti` and `--typ` set expectations (`--typ` follows RFC 9068, e.g. `at+jwt`), and
  `--require CLAIM` demands a claim. A payload that is not a JSON object
  (such as the RFC 9964 examples) is a JWS but not a JWT: it verifies with a
  `NO CLAIMS CHECKED` warning, unless claims were expected.
- **`jku` and `x5u` are never followed**, and `x5c` is trusted only with
  `--ca`. A `jwk` header (as in ACME new-account requests) is used only
  when no key is given, and then a good signature exits 8: it shows only
  that the holder of that key signed. A given key pins the signer; a
  `jwk` with private members is refused.
- **JSON serializations** (RFC 7515 §7.2) are read as well as the compact
  form: flattened, and general, whose signatures are each verified and
  reported (any that fails sets the exit status). The unprotected
  `header` is shown apart from the protected one, since nothing signs it,
  and a member in both is refused. A file may hold one over several
  lines, or one per line.
- **Detached payloads** (RFC 7515 Appendix F): `--payload FILE` gives the
  exact bytes of the payload of a token whose payload segment is empty,
  or of a JSON serialization with no `payload` member.
  A token with its own payload is refused (exit 64) rather than either
  payload being used silently; without `--payload`, an empty segment is
  an empty payload. `--diagnose` notices a trailing newline or a payload
  given base64url-encoded.
- **ACME requests** (RFC 8555): `--profile=acme` applies the request rules
  of §6.2: the flattened JSON serialization only, a protected header only,
  with `nonce`, `url`, and exactly one of `jwk` and `kid`; no MAC, no
  `none`. It also checks the nested JWS of an external account binding
  (§7.3.4: a MAC over the account key, with the request's `url`; give the
  MAC key with `--eab-key FILE`, a JWK or the base64url string a CA hands
  out) and of a key rollover (§7.3.5: signed by the new key in its `jwk`,
  with the request's `url`, over the account URL and the old key that
  signed the request). A nested JWS that verifies but does not bind the
  request is a signature failure (exit 3). Without `--key`, a
  `jwk`-signed request verifies with exit 8, as above. `jwt acme keyauth`
  gives a challenge's key authorization and the values derived from it,
  and `jwt cert show` recognises a tls-alpn-01 certificate's
  `acmeIdentifier` (printed like the dns-01 TXT value, so the two
  compare).
- **A key's own `x5c` must agree with it.** In a key file or key set, the
  first certificate of a JWK's `x5c` must hold the JWK's key, and `x5t` and
  `x5t#S256` must be its thumbprints; a key that contradicts itself is
  refused (skipped, with a note, in a key set). An expired certificate is
  only noted (`--verbose`): the key match is what counts.

**`--diagnose`.** After a failure, this retries likely mistakes and reports
any that would have verified: an HMAC secret with its trailing newline
removed, or decoded from base64 or hex; ignoring the `kid`; allowing a weak
key. It never accepts the token.

**Exit codes.** `jwt` uses distinct exit codes that you can script against:
0 means the signature verified against a key you chose and the claims are
valid. 8 means the signature verified, but against a key that the token
itself chose. Other codes separate malformed input, bad signatures, invalid
claims, key problems and policy refusals; 9 means `jwt diff` found a
difference. 1 is never used. `jwt help
exit-codes` lists them all.

**Fetching.** Fetches are https only (`--insecure-http` overrides), capped
at 1 MiB, and cached; `--no-cache` bypasses the cache. If a token's `kid` is
missing from a cached key set, the set is refetched once, for key rotation.
See [Fetching and caching](#fetching-and-caching) for the details.

## Debugging

**Recognized tokens.** `decode` and `verify` recognize, by their contents,
Kubernetes service account tokens (legacy and projected), GitHub Actions
OIDC tokens, SPIFFE JWT-SVIDs, OpenID Connect Back-Channel Logout tokens,
Security Event Tokens (RFC 8417), and OAuth request objects (JAR, RFC 9101)
and JARM responses. They explain those claims (a pod binding, what a GitHub
`sub` admits, a SET's event types) and warn where a token breaks its
profile's rules. Recognition says nothing about who signed a token. A token
too big for a cookie (4096 bytes), a common header limit (8190) or Node.js
(16384) gets a `SIZE` warning.

**`jwt extract`** finds JWTs in any text: `curl -v` output, a browser's
"Copy as cURL", raw HTTP headers, `Set-Cookie` and `Cookie` lines, URLs,
form bodies and JSON. Each token is printed once, for piping to
`jwt verify -`, with where it was found on stderr. Cookies split into chunks
(`name.0`, `name.1`, …) are put back together, and a `base64-` prefix is
decoded. `Set-Cookie` lines are checked: size, `Secure`, `HttpOnly`,
`SameSite=None`, the `__Host-` and `__Secure-` prefix rules, and the
cookie's lifetime against the token's `exp`. Values that are not JWTs are
never printed. `show --extract` and `verify --extract` do the same and then
show or verify each token.

**`jwt diff A B`** compares two tokens member by member, and prints each
difference with its path: a JSON Pointer (RFC 6901), or a jq path with
`--jq-paths`. Arrays of strings and numbers (audiences, scopes, allow lists)
are compared as sets, so a subject moved from an allow list to a deny list
is one `moved` line. Time fields show the change in time; `--json` is for
tools. The exit status is 0 if they are the same and 9 if they differ.

```
/payload/nats/pub/allow/0  moved to /payload/nats/pub/deny/0  "foo.>"
/payload/exp  changed  1796947200 → 1796950800  // +1h: 2026-12-11T00:00:00Z → 2026-12-11T01:00:00Z
```

**`jwt cert show`** shows certificates from PEM, DER, or the `x5c` of a JWK,
JWK Set or token, with the fingerprints people compare them by: `x5t#S256`
and `x5t`, `pin-sha256` (the SPKI hash, as for curl's `--pinnedpubkey`),
the RFC 7638 thumbprint of the key, and the SHA-256 that `openssl x509
-fingerprint` prints. A chain is checked link by link. `--pem` writes the
certificates out, to take a chain from a token for other tools. With
`--jsonc` as well, each certificate's annotated description comes before
its PEM block, and the output is still a PEM bundle; with `--json` as well,
each JSON object gains a `pem` member.

**`jwt time`** converts between epoch seconds, RFC 3339 and durations from
now (`jwt time now 1796947200 -2h 2026-12-11T00:00:00Z`), and warns about a
value that only makes sense as milliseconds.

**`jwt hmac`** computes an HMAC, or checks one in constant time with
`--expect` (exit 0, or 3). `--github`, `--stripe` and `--slack` build and
read those services' webhook signature headers, timestamps included. The
secret comes from `--secret-file` or `--secret-env`, never the command line.
`--diagnose` reports which usual mistake explains a mismatch: a newline in
the secret or the body, CRLF, a re-serialized JSON body, a secret that
should be decoded, another hash. `--format` with `--expect` also prints the
HMAC computed.

## Signing

The payload comes from a file or stdin, and is signed exactly as given.

- **Payload.** It must be one JSON object, unless `--any-payload` is given.
  `--iat`, `--exp DUR|TIME` and `--nbf DUR|TIME` set just those members
  (durations look like `1h`, `-5m`, `30d` or `2w`; times are RFC 3339 or
  epoch seconds). Everything else is left untouched: `1.50` stays `1.50`.
  There is deliberately no syntax for building claims.
- **Header.** `alg` comes from `--alg`, else the JWK's `alg`, else the
  natural choice for the key type (`Ed25519`, not the deprecated `EdDSA`).
  `kid` comes from the JWK's `kid`, else its RFC 7638 thumbprint; HMAC keys
  never get a default `kid`. `typ` defaults to `JWT`. `--header-file` adds
  more members.
- **Behaviour.** ML-DSA and SLH-DSA signing is hedged by default;
  `--deterministic` gives reproducible output. Every token is verified
  before it is printed.
- **No private keys in tokens.** A payload or header file that holds private
  key material is refused (exit 7) unless `--dangerous-embed-private` is
  given.

`keygen` and `--out` write new files with mode 0600, and never overwrite an
existing file.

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

The `strength:` line deliberately states no bit-security figure: those
depend on the best known attack, and attacks improve. It says instead what
does not date: `quantum-vulnerable` (RSA and elliptic curves),
`post-quantum` with the NIST category from FIPS 204 or 205, or `symmetric`,
then the algorithm and its parameters. RSA-2048 and the 256-bit curves are
acceptable for now, but tagged so that they can be reclassified with a
one-line change.

## NATS

NATS JWTs are recognised by their `nats` claims object. `decode` then
annotates nkeys (role, algorithm and ID) and NATS timestamps, and warns
loudly about any seed or private key inside a token.

`verify` needs no key source for NATS JWTs:

- **Ed25519 tokens.** The `iss` is itself the public key.
- **ML-DSA tokens.** The `iss` is a hash ID. The full key comes from the
  token where nats-io/jwt allows it (an operator signed by itself, an account
  signed by its own key, an authorization request signed by its server), or
  else from `--issuer-nkey NKEY|FILE` or `--issuer-nkey-seed FILE`. Either
  way, it must hash to `iss`. A user JWT never carries its issuer's key.
- **v1 tokens** (nats-io/jwt before v2) sign only the payload segment, so
  their header is not protected. The output warns about this, and `--typ`
  is refused. This applies only to NATS issuer keys and the alg `ed25519`
  over v1 claims, so it cannot strip the protection from an ordinary token.

When the key came from the token itself, a good signature shows only that
`iss` signed the token, not that `iss` is anyone you trust: `verify` exits
8, not 0. Pin the issuer with `--iss`, `--issuer-nkey` or
`--issuer-nkey-seed` for exit 0.

`verify` also applies the nats-io/jwt v2.9.1 binding rules, and reports a
breach as a `NATS:` claim failure: the issuer's role must suit the claim
type; signing keys must be valid keys of the right role, never the
account's own key; a classical issuer cannot vouch for post-quantum signing
keys; and an `iss` holding a seed is refused (and never shown). `nsc` and
nats-server remain authoritative.

`--issuer-nkey-seed FILE` reads a seed, such as an nsc `.nk` file, and uses
only the public key derived from it. A creds file holds the user's seed,
not its issuer's, and the error says so.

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
and are not exported. A seed is read only from a file or stdin, and only
`gen`, `export --private` and `import --private` print one.

## Scripting and agents

Judge a result by the exit code (see `jwt help exit-codes`), never by
whether `decode` succeeded: `decode` does not verify.

`jwt version --json` describes the build for tools that manage installs: its
version and VCS details, `features` (such as `memory_erasure`), the Go build
settings, and the modules linked in. `schema` is the format's version, now
2: new members can appear without changing it, but removing a member or
changing its meaning increments it. (Version 1, in v0.1.0, also listed the
commands, help topics, algorithms and exit codes; `jwt help` has those:
`jwt help algorithms`, `jwt help exit-codes`.)

```bash
jwt version --json | jq -e '.schema == 2 and .features.memory_erasure'
```

`jwt version --sbom cyclonedx` and `jwt version --sbom spdx` write a
software bill of materials for the binary (CycloneDX 1.6 or SPDX 2.3, as
JSON), from what the Go toolchain recorded in it: the modules linked in
with their licenses, the standard library, the build settings and the
binary's SHA-256. SPDX has every build setting, the VCS details and each
module's go.sum hash, in comments. CycloneDX has only what the CycloneDX
property taxonomy names (`cdx:gomod`: `GOOS`, `GOARCH`, `CGO_ENABLED`, the
Go version and build tags), and the commit time as the document's time. A
binary always gives the same document. Each release also has these as
files; see [Install](#install).

`jwt help skill` prints an [Agent Skill](https://agentskills.io) (`SKILL.md`)
that teaches an AI agent to use `jwt` safely: judge by the exit code, never
treat `decode` as verification, keep secrets off the command line. Save it
in your agent's skills directory as `jwt/SKILL.md`, and regenerate it after
upgrading.

## Security details

### Secrets

Secrets come only from files, stdin and environment variables, never from
the command line. `jwt help secrets` gives the rules in brief; in full:

- **Command-line values are echoed freely**, since they are already on your
  screen and in your shell history. The exception is anything that looks
  like private key material: an nkey seed (even mistyped, or run into other
  text as in `SEED=SU…`), PEM private-key armour, a creds file, a JWK with
  private members, or base64 of a DER private key. That is refused without
  being shown, wherever it is typed, with a reminder that it is now in your
  shell history. A word that `jwt` does not know (a sub-command, help topic,
  role or algorithm) is echoed only if it is a plain word.
- **Values read from a file, an environment variable or stdin are never
  echoed** if they could be secret. Errors about a malformed key or secret
  give a position, not the offending bytes.
- `--secret-env` and `--env` take a variable's name. A value that is not a
  valid name might be the secret itself, so it is not shown. Nor is the name
  given to `--secret-file` when that file cannot be read.
- A public key, certificate or public nkey given as an HMAC secret is
  refused (exit 7): anyone could forge with it, as in the algorithm-confusion
  attack. `--dangerous-public-key-secret` allows it, to test that attack.
- An empty HMAC secret, from a file or a JWK, is refused (exit 5): it is
  most likely a lookup that failed, and anyone can make its signatures.
  `--allow-empty-secret` allows it, for building test cases (`verify`,
  `sign` and `hmac`).
- HMAC keys in a JWK Set are skipped with a note: a key set is public, so it
  cannot hold a secret.
- A string in a token that looks like private key material gets a
  `WARNING:` comment.
- `jwks show` redacts private members (`"d": "<redacted: 32 bytes>"`) unless
  `--show-private` is given.
- HMAC keys have no thumbprint: it would be an unsalted hash of the secret.
- URLs with a user name or password are refused, and a URL or file name that
  looks like `user:pass@host` is not shown in messages.
- A test plants secrets of every kind in files, variables and arguments,
  runs the commands over them, and fails if any 12-character run of a
  secret appears in the output.

### Memory erasure

Every command runs under `runtime/secret`, which erases the registers, stack
and heap memory used while handling seeds, private keys, HMAC secrets and
creds files. Clearing buffers by hand misses the copies made by string
conversions, decoders and libraries; `runtime/secret` covers those too. This
needs Linux on amd64 or arm64 (elsewhere the code runs unchanged, and
nothing is erased), and a build with `GOEXPERIMENT=runtimesecret`. Release
binaries and `make release` have it; `go.mod` cannot set an experiment, so
for `go install`:

```bash
GOEXPERIMENT=runtimesecret go install go.pennock.tech/jwt/cmd/jwt@latest
```

`jwt version` says whether the build erases memory. Either way this is
best-effort hygiene, shortening how long a secret could reach swap or a core
dump. It is no substitute for keeping secrets out of output.

### Terminal safety

Text from tokens, files and servers can hold terminal control sequences.
Messages, JSONC comments and JSON strings show control characters, C1
controls and bidirectional formatting characters as escapes. In JSON
strings that is a `\uXXXX` escape, so the value is unchanged. `--raw` on a
terminal escapes them too.

### Fetching and caching

Fetches are https only unless `--insecure-http` is given, and capped at
1 MiB. Responses are cached under the user cache directory (`jwt/`). The
cache honours Cache-Control and revalidates with ETag and Last-Modified,
but keeps a response for at most 24 hours, whatever its max-age. It keeps
only responses fetched over https at every hop: a response reached by a
redirect to plain http is never cached. The cache directory must be a real
directory (not a symlink) and, on Unix, owned by you and inaccessible to
anyone else; otherwise it is not used.

Files and stdin are read up to 64 MiB; larger input is an error, never
silently truncated.

## Development

```bash
go test ./...
make test-secret    # again with GOEXPERIMENT=runtimesecret, as release builds use
golangci-lint run
```

`testdata/corpus/` holds test vectors, with their provenance and licences in
its README: the RFC 7515, 7519, 8037 and 9964 examples, the JOSE Cookbook,
the SLH-DSA draft's vectors, and the nats-io/jwt and nkeys post-quantum
vectors. CI also verifies the corpus, and a token from `jwt sign` for every
algorithm, with Python's `cryptography` as an independent implementation
(`testdata/corpus/gen/`).

The GitHub Actions in this repository are pinned by commit hash:
`pinact run -u --min-age 7` updates them, and `zizmor` audits the workflows
(CI runs it too).

[FUTURE.md](FUTURE.md) lists what is planned (ACME), ideas left for later
(bound tokens, gateway profiles, JWE decryption, SD-JWT, HAR files), what
has no current plans, and the rule for what is in scope.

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

Each of the three jobs holds only the credentials it needs. The tests and
the build, which run the repository's code and its dependencies, have
read-only access. The provenance job can mint an OIDC token and store
attestations, and the release job can write releases; neither runs the
repository's code. They pass the archives on as workflow artifacts, checked
against `SHA256SUMS` at each step. Artifact attestations need the repository
to be public (or on GitHub Enterprise Cloud).

If the tag push starts no run (a `[ci skip]` in the tagged commit's
message suppresses it), or the run fails, start it by hand on the tag:
`gh workflow run release.yaml --ref vX.Y.Z`. A manual run must be on a
tag, so that the provenance names the tag as its source, and it refuses a
tag that already has a release. Only tags made after this was added (from
v0.3.1) have the manual trigger.

Review the draft, then publish it. The repository should have immutable
releases enabled (Settings → General → Releases): once a release is
published, its tag and assets cannot be changed or replaced, which is why
the workflow stops at a draft.

## Licence

Copyright 2026 Pennock Tech, LLC.

Licensed under the [Apache License, Version 2.0](LICENSE). Test vectors under
`testdata/corpus/` keep their own terms, recorded in that directory's README.
