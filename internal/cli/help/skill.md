---
name: jwt
description: Decode, verify and sign JSON Web Tokens (JWS/JWT) with the jwt command-line tool, including OIDC/JWKS verification, NATS JWTs and nkeys, and post-quantum ML-DSA and SLH-DSA. Use when inspecting or checking a JWT, an ID or access token, a JWK or JWK Set, a NATS creds file or nkey, or when a script must decide whether a token is valid.
---

# jwt

`jwt` decodes, verifies and signs JSON Web Tokens. This file comes from
`jwt help skill` in jwt {{VERSION}}; regenerate it when jwt is upgraded.
`jwt version` reports the installed version (`--json` for a script).
`jwt help algorithms` lists the algorithms it signs and verifies.

## Rules

- **`decode` never verifies**, nor do `diff`, `extract` or `cert show`.
  Only `jwt verify` checks a signature. Never report a token as valid from
  their output, nor from a "looks like" line, which is by contents only.
- **Judge by the exit code, not by reading the output.** 0 means the
  signature verified against a key you chose and the claims are valid. 8
  means it verified only against a key the token itself named: say so, and
  pin the issuer (`--iss`, `--issuer-nkey`) for a real answer.
- **Never put a secret on the command line.** HMAC keys go in
  `--secret-file FILE` or `--secret-env VAR`; private keys and nkey seeds in
  files. jwt refuses key material in arguments, and it is then in the shell
  history: tell the user to replace the key.
- **Prefer `@FILE`, `-` (stdin) or `--env VAR` to a token argument**, which
  other users can see with ps(1).
- Do not print private keys or seeds back to the user. `keygen`, `jwk
  convert --private`, `nkey gen`, `nkey export --private`, `nkey import
  --private` and `jwks --show-private` emit private material: use `--out
  FILE` (created 0600) instead of stdout where there is one.
- Do not pass `--allow-weak-crypto`, `--allow-none`, `--ignore-exp`,
  `--ignore-unknown-crit`, `--insecure-http`, `--dangerous-embed-private`,
  `--dangerous-public-key-secret` or `--allow-empty-secret` unless the user
  asked for exactly that.

## Commands

```
jwt decode [TOKEN|-|@FILE]              show header and claims; never verifies
jwt verify KEY-SOURCE [EXPECTATIONS] [TOKEN|-|@FILE]
jwt sign --key FILE [--iat] [--exp 1h] [PAYLOAD-FILE|-]
jwt keygen --alg ALG --out FILE [--public-out FILE]
jwt jwk thumbprint|public|convert [FILE|-]
jwt jwks show FILE|URL | --issuer URL
jwt nkey gen|public|inspect|export|import ...
jwt extract [FILE|-]                    find the JWTs in headers, cookies, curl -v output, JSON
jwt diff TOKEN1 TOKEN2                  differences by JSON Pointer path; exit 9 if any
jwt cert show [FILE|-]                  certificates (PEM, DER, x5c) with thumbprints and pins
jwt acme keyauth --token TOKEN [KEY]    ACME key authorization, dns-01/http-01/tls-alpn-01 values
jwt time [TIME ...]                     epoch seconds <-> RFC 3339
jwt hmac --secret-file FILE [--github|--stripe|--slack] [--expect SIG] [FILE|-]
jwt base64url [-d] [FILE|-]
jwt help [COMMAND|TOPIC]
```

Key sources for verify: `--key FILE` (JWK, JWK Set, PEM, DER),
`--secret-file`/`--secret-env` (HMAC), `--jwks URL|FILE`, `--issuer URL`
(OIDC discovery; a trailing `/` or other respelling of the URL is noted,
and the token's `iss` must match the metadata's spelling),
`--issuer-from-token` (keys from the token's own `iss`: exit 8 unless
`--iss` pins it; non-public hosts refused unless `--allow-private-hosts`), `--ca FILE` with `--ca-name NAME` (the token's x5c
chain). NATS JWTs need none, but then exit 8 unless
`--issuer-nkey NKEY|FILE` or `--issuer-nkey-seed FILE` pins the issuer.
A token with a `jwk` header (ACME new-account requests) needs none either,
but then exits 8; `--key` pins the expected key for 0. For ACME requests
add `--profile=acme` (RFC 8555 rules, nested EAB and key-change JWSs;
`--eab-key FILE` verifies the EAB MAC).

Expectations: `--aud`, `--iss`, `--sub`, `--jti`, `--typ`, `--require CLAIM`,
`--leeway DUR` (for exp, nbf and an `iat` in the future). `--payload FILE`
gives a detached payload (a token with an empty payload segment, or JSON
with no `payload` member). `--at TIME` checks times as at another moment.

To find tokens in a log, HTTP capture or cookie jar, use `jwt extract` or
`--extract`, rather than copying them out by hand: it never prints values
that are not JWTs. `jwt hmac` takes the secret only from a file or
environment variable, like verify; `--expect` compares in constant time.

## Output

- When stdout is not a terminal, output is plain JSON: the header, then the
  payload, as two documents (`--envelope` for one object, `-H` for the
  payload only). Warnings and the verdict go to stderr.
- `--jsonc` adds `//` comments: times, key descriptions, warnings.
- `-q` (verify) prints nothing but errors; use the exit code.
- `--diagnose` (verify) says which likely mistake would have verified.

## Exit codes

{{EXIT_CODES}}

More: `jwt help topics`, `jwt help COMMAND`.
