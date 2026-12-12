#compdef jwt
# zsh completion for jwt (devel), written by 'jwt completion zsh'.
#
# Install as _jwt in a directory on $fpath (before compinit runs), or load
# it into a running shell with: source <(jwt completion zsh)
#
# Each kind of value completes through a function _jwt_type_TAG, defined
# below only if it is not defined already: define your own first to
# change one.  While a kind completes, the argument field of the context
# is its tag, so zstyle can tell kinds apart, for example:
#
#   zstyle ':completion:*:*:jwt*:key-files:*' file-patterns \
#       '*.(pem|jwk|json|der|key)(-.):key-files:key\ file *(-/):directories'
#
# Nothing here runs jwt: everything is generated into this file.

(( $+functions[_jwt_type_acme_tokens] )) ||
_jwt_type_acme_tokens() {
  _message -e acme-tokens 'ACME challenge token'
}

(( $+functions[_jwt_type_algorithms] )) ||
_jwt_type_algorithms() {
  _jwt_choose algorithms 'algorithm' "$@"
}

(( $+functions[_jwt_type_audiences] )) ||
_jwt_type_audiences() {
  _message -e audiences 'audience (aud)'
}

(( $+functions[_jwt_type_bits] )) ||
_jwt_type_bits() {
  _jwt_choose bits 'RSA modulus size in bits' "$@"
}

(( $+functions[_jwt_type_ca_files] )) ||
_jwt_type_ca_files() {
  local curcontext="${curcontext%:*}:ca-files" ret=1
  _wanted ca-files expl 'PEM certificates to trust' _files && ret=0
  return ret
}

(( $+functions[_jwt_type_cert_files] )) ||
_jwt_type_cert_files() {
  local curcontext="${curcontext%:*}:cert-files" ret=1
  _wanted cert-files expl 'certificate file (PEM or DER, a JWK or JWK Set with x5c, or a token)' _files && ret=0
  return ret
}

(( $+functions[_jwt_type_claims] )) ||
_jwt_type_claims() {
  _message -e claims 'claim name'
}

(( $+functions[_jwt_type_durations] )) ||
_jwt_type_durations() {
  _message -e durations 'duration such as 30s, 5m or 1h'
}

(( $+functions[_jwt_type_encodings] )) ||
_jwt_type_encodings() {
  _jwt_choose encodings 'encoding' "$@"
}

(( $+functions[_jwt_type_env_vars] )) ||
_jwt_type_env_vars() {
  local curcontext="${curcontext%:*}:env-vars"
  _parameters -g '*export*'
}

(( $+functions[_jwt_type_files] )) ||
_jwt_type_files() {
  local curcontext="${curcontext%:*}:files" ret=1
  _wanted files expl 'file' _files && ret=0
  return ret
}

(( $+functions[_jwt_type_formats] )) ||
_jwt_type_formats() {
  _jwt_choose formats 'format' "$@"
}

(( $+functions[_jwt_type_hashes] )) ||
_jwt_type_hashes() {
  _jwt_choose hashes 'hash' "$@"
}

(( $+functions[_jwt_type_help_topics] )) ||
_jwt_type_help_topics() {
  if (( CURRENT == 2 )); then
    _jwt_commands
    local -a topics=('topics:this list' 'algorithms:the algorithms jwt signs and verifies, and nkey algorithms' 'exit-codes:what each exit status means' 'input:ways to give jwt a token' 'secrets:how secrets are read, kept out of output, and erased' 'skill:an Agent Skill (SKILL.md) for AI agents that use jwt')
    _describe -t help-topics 'help topic' topics
  else
    case $words[2] in
      jwk) local -a subs=('convert:convert keys between JWK and PEM' 'public:strip private material from keys' 'thumbprint:print each key'\''s RFC 7638 thumbprint'); _describe -t commands 'jwk sub-command' subs ;;
      jwks) local -a subs=('show:show a JWK Set with each key annotated'); _describe -t commands 'jwks sub-command' subs ;;
      nkey) local -a subs=('export:write signing nkeys as JWK or PEM' 'gen:make an nkey pair' 'import:turn a JWK, PEM or DER key into an nkey' 'inspect:describe each key\: kind, role, algorithm, ID' 'public:print the full public key of each nkey'); _describe -t commands 'nkey sub-command' subs ;;
      acme) local -a subs=('keyauth:key authorization and challenge values for a token'); _describe -t commands 'acme sub-command' subs ;;
      cert) local -a subs=('show:describe certificates\: thumbprints, pins, the chain'); _describe -t commands 'cert sub-command' subs ;;
    esac
  fi
}

(( $+functions[_jwt_type_issuer_urls] )) ||
_jwt_type_issuer_urls() {
  _jwt_url issuer-urls
}

(( $+functions[_jwt_type_issuers] )) ||
_jwt_type_issuers() {
  _message -e issuers 'issuer (iss)'
}

(( $+functions[_jwt_type_json_files] )) ||
_jwt_type_json_files() {
  local curcontext="${curcontext%:*}:json-files" ret=1
  _wanted json-files expl 'JSON file' _files && ret=0
  return ret
}

(( $+functions[_jwt_type_jwks_sources] )) ||
_jwt_type_jwks_sources() {
  if [[ $PREFIX == *:* ]]; then
    _jwt_url jwks-sources
    return
  fi
  local curcontext="${curcontext%:*}:jwks-sources" ret=1
  _wanted jwks-sources expl 'JWK Set file' _files && ret=0
  _jwt_url jwks-sources && ret=0
  return ret
}

(( $+functions[_jwt_type_jwt_ids] )) ||
_jwt_type_jwt_ids() {
  _message -e jwt-ids 'JWT ID (jti)'
}

(( $+functions[_jwt_type_key_files] )) ||
_jwt_type_key_files() {
  local curcontext="${curcontext%:*}:key-files" ret=1
  _wanted key-files expl 'key file (JWK, JWK Set, PEM or DER)' _files && ret=0
  return ret
}

(( $+functions[_jwt_type_kids] )) ||
_jwt_type_kids() {
  _message -e kids 'key ID (kid)'
}

(( $+functions[_jwt_type_labels] )) ||
_jwt_type_labels() {
  _message -e labels 'PEM label such as CERTIFICATE'
}

(( $+functions[_jwt_type_names] )) ||
_jwt_type_names() {
  _message -e names 'name: DNS name, IP address, URI or email address'
}

(( $+functions[_jwt_type_nkey_files] )) ||
_jwt_type_nkey_files() {
  local curcontext="${curcontext%:*}:nkey-files" ret=1
  _wanted nkey-files expl 'file of nkeys or seeds' _files && ret=0
  _message -e nkey-files 'or a public nkey'
  return ret
}

(( $+functions[_jwt_type_nkeys] )) ||
_jwt_type_nkeys() {
  local curcontext="${curcontext%:*}:nkeys" ret=1
  _wanted nkeys expl 'file of public nkeys' _files && ret=0
  _message -e nkeys 'or a public nkey (never a seed: those only in files)'
  return ret
}

(( $+functions[_jwt_type_numbers] )) ||
_jwt_type_numbers() {
  _message -e numbers 'number'
}

(( $+functions[_jwt_type_output_files] )) ||
_jwt_type_output_files() {
  local curcontext="${curcontext%:*}:output-files" ret=1
  _wanted output-files expl 'new file to write (created 0600; never overwritten)' _files && ret=0
  return ret
}

(( $+functions[_jwt_type_pointers] )) ||
_jwt_type_pointers() {
  _message -e pointers 'JSON Pointer such as /nats/expires ('\''*'\'' matches any member)'
}

(( $+functions[_jwt_type_profiles] )) ||
_jwt_type_profiles() {
  _jwt_choose profiles 'profile' "$@"
}

(( $+functions[_jwt_type_roles] )) ||
_jwt_type_roles() {
  _jwt_choose roles 'nkey role' "$@"
}

(( $+functions[_jwt_type_secret_files] )) ||
_jwt_type_secret_files() {
  local curcontext="${curcontext%:*}:secret-files" ret=1
  _wanted secret-files expl 'file holding a secret' _files && ret=0
  return ret
}

(( $+functions[_jwt_type_shells] )) ||
_jwt_type_shells() {
  _jwt_choose shells 'shell' "$@"
}

(( $+functions[_jwt_type_signatures] )) ||
_jwt_type_signatures() {
  _message -e signatures 'signature: hex or base64, or the service'\''s header'
}

(( $+functions[_jwt_type_subjects] )) ||
_jwt_type_subjects() {
  _message -e subjects 'subject (sub)'
}

(( $+functions[_jwt_type_time_zones] )) ||
_jwt_type_time_zones() {
  local curcontext="${curcontext%:*}:time-zones" ret=1
  local -a fixed=('UTC:Coordinated Universal Time' 'local:the local time zone')
  _describe -t time-zones 'time zone: UTC, local, or an IANA zone name' fixed && ret=0
  _time_zone && ret=0
  return ret
}

(( $+functions[_jwt_type_times] )) ||
_jwt_type_times() {
  _message -e times 'time: RFC 3339, epoch seconds, or a duration from now such as -2h'
}

(( $+functions[_jwt_type_timestamps] )) ||
_jwt_type_timestamps() {
  _message -e timestamps 'timestamp: epoch seconds, or now'
}

(( $+functions[_jwt_type_token_files] )) ||
_jwt_type_token_files() {
  local curcontext="${curcontext%:*}:token-files" ret=1
  _wanted token-files expl 'file holding tokens' _files && ret=0
  return ret
}

(( $+functions[_jwt_type_token_urls] )) ||
_jwt_type_token_urls() {
  _jwt_url token-urls
}

(( $+functions[_jwt_type_tokens] )) ||
_jwt_type_tokens() {
  local curcontext="${curcontext%:*}:tokens"
  if (( ${+opt_args[-f]} || ${+opt_args[--files]} || ${+opt_args[--creds]} )); then
    _jwt_type_token_files
  elif (( ${+opt_args[-u]} || ${+opt_args[--urls]} )); then
    _jwt_type_token_urls
  elif compset -P '@'; then
    _jwt_type_token_files
  else
    local -a at=('@:@FILE, a file of tokens')
    _describe -t token-sources 'token source' at -S '' -q
    _message -e tokens 'TOKEN (a token on the command line is visible to ps: prefer - or @FILE)'
  fi
}

(( $+functions[_jwt_type_types] )) ||
_jwt_type_types() {
  _message -e types 'typ value such as JWT or at+jwt'
}

(( $+functions[_jwt_type_urls] )) ||
_jwt_type_urls() {
  _jwt_url urls
}

# _jwt_choose TAG DESCRIPTION LIST [SEPARATOR]: one value of a list, or
# several joined by SEPARATOR.
_jwt_choose() {
  local -a vals
  vals=("${(@f)_jwt_lists[$3]}")
  if [[ -n $4 ]]; then
    _sequence -s "$4" _describe -t "$1" "$2" vals
  else
    _describe -t "$1" "$2" vals
  fi
}

# _jwt_url TAG: a URL, through _urls, so that the urls style works as it
# does elsewhere (a directory of schemes, hosts and paths; a file; or a
# list of URLs), with bookmarks, and host names when there is no URL
# database.  The argument field of the context is TAG, so each kind of URL
# can have its own:
#   zstyle ':completion:*:*:jwt*:issuer-urls:*' urls ~/.zsh/urls/issuers
# Of the schemes, only those jwt fetches are offered: https, and http
# after --insecure-http.
_jwt_url() {
  local curcontext="${curcontext%:*}:$1" expl
  local -a urls schemes=(https://)
  zstyle -a ":completion:${curcontext}:urls" urls urls
  if [[ $PREFIX == *:* ]] || (( $#urls > 1 )) || [[ $#urls -eq 1 && ! -d $urls[1] ]]; then
    _urls
    return
  fi
  (( ${+opt_args[--insecure-http]} )) && schemes+=(http://)
  (( $#urls )) && [[ -d $urls[1]/bookmark ]] && schemes+=(bookmark:)
  _wanted prefixes expl 'URL prefix' compadd -S '' -a schemes
}

# _jwt_stdin_or ACTION...: "-" for stdin, and what ACTION completes.
_jwt_stdin_or() {
  local ret=1
  local -a std=('-:standard input')
  _describe -t stdin 'standard input' std && ret=0
  "$@" && ret=0
  return ret
}

_jwt_commands() {
  local -a cmds=(
    'decode:show a token'\''s header and claims (never verifies)'
    'show:the same as decode'
    'verify:verify a token'\''s signature and claims'
    'diff:compare two tokens, with the path to each difference'
    'extract:find tokens in HTTP headers, cookies, curl output, URLs, JSON'
    'sign:sign a JSON payload (stdin or file) and print the token'
    'keygen:generate a signing key (JWK or PEM)'
    'jwk:thumbprint, public, convert\: work with JWKs and PEM keys'
    'jwks:show a JWK Set (file, URL or issuer) with annotations'
    'nkey:gen, public, inspect, export, import\: work with NATS nkeys'
    'hmac:compute or check an HMAC (webhooks\: GitHub, Stripe, Slack)'
    'acme:keyauth\: ACME key authorizations and challenge values'
    'cert:show certificates (PEM, DER, x5c) with thumbprints and pins'
    'time:convert times\: epoch seconds, RFC 3339, durations from now'
    'base64url:base64url (or base64/PEM) encode and decode'
    'b64u:the same as base64url'
    'completion:completion zsh|bash|fish\: write a shell completion script'
    'version:show the version (--json for tools, --sbom for an SBOM)'
    'help:help [COMMAND|TOPIC]\: a command'\''s options, or a topic (jwt help topics)'
  )
  _describe -t commands 'jwt command' cmds
}

typeset -gA _jwt_lists
_jwt_lists[1]='none:none
ES256:ECDSA P-256
ES384:ECDSA P-384
ES512:ECDSA P-521
ES256K:ECDSA secp256k1
Ed25519:EdDSA Ed25519
Ed448:EdDSA Ed448
EdDSA:EdDSA (deprecated)
ed25519-nkey:EdDSA Ed25519 (private use)
ed25519:EdDSA Ed25519 (private use)
HS256:HMAC SHA-256
HS384:HMAC SHA-384
HS512:HMAC SHA-512
ML-DSA-44:ML-DSA
ML-DSA-65:ML-DSA
ML-DSA-87:ML-DSA
RS256:RSASSA-PKCS1-v1_5 SHA-256
PS256:RSASSA-PSS SHA-256
RS384:RSASSA-PKCS1-v1_5 SHA-384
PS384:RSASSA-PSS SHA-384
RS512:RSASSA-PKCS1-v1_5 SHA-512
PS512:RSASSA-PSS SHA-512
SLH-DSA-SHA2-128s:SLH-DSA (draft)
SLH-DSA-SHAKE-128s:SLH-DSA (draft)'
_jwt_lists[2]='acme:RFC 8555 ACME requests'
_jwt_lists[3]='raw
base64
base64url
hex'
_jwt_lists[4]='ES256:ECDSA P-256
ES384:ECDSA P-384
ES512:ECDSA P-521
ES256K:ECDSA secp256k1
Ed25519:EdDSA Ed25519
Ed448:EdDSA Ed448
EdDSA:EdDSA (deprecated)
ed25519-nkey:EdDSA Ed25519 (private use)
HS256:HMAC SHA-256
HS384:HMAC SHA-384
HS512:HMAC SHA-512
ML-DSA-44:ML-DSA
ML-DSA-65:ML-DSA
ML-DSA-87:ML-DSA
RS256:RSASSA-PKCS1-v1_5 SHA-256
PS256:RSASSA-PSS SHA-256
RS384:RSASSA-PKCS1-v1_5 SHA-384
PS384:RSASSA-PSS SHA-384
RS512:RSASSA-PKCS1-v1_5 SHA-512
PS512:RSASSA-PSS SHA-512
SLH-DSA-SHA2-128s:SLH-DSA (draft)
SLH-DSA-SHAKE-128s:SLH-DSA (draft)'
_jwt_lists[5]='ES256:ECDSA P-256
ES384:ECDSA P-384
ES512:ECDSA P-521
ES256K:ECDSA secp256k1
Ed25519:EdDSA Ed25519
Ed448:EdDSA Ed448
HS256:HMAC SHA-256
HS384:HMAC SHA-384
HS512:HMAC SHA-512
ML-DSA-44:ML-DSA
ML-DSA-65:ML-DSA
ML-DSA-87:ML-DSA
RS256:RSASSA-PKCS1-v1_5 SHA-256
PS256:RSASSA-PSS SHA-256
RS384:RSASSA-PKCS1-v1_5 SHA-384
PS384:RSASSA-PSS SHA-384
RS512:RSASSA-PKCS1-v1_5 SHA-512
PS512:RSASSA-PSS SHA-512
SLH-DSA-SHA2-128s:SLH-DSA (draft)
SLH-DSA-SHAKE-128s:SLH-DSA (draft)'
_jwt_lists[6]='2048
3072
4096'
_jwt_lists[7]='jwk:JSON Web Key
pem:PEM\: PKCS #8 or SPKI'
_jwt_lists[8]='Ed25519:ed25519
ML-DSA-44:ml-dsa-44
ML-DSA-65:ml-dsa-65
ML-DSA-87:ml-dsa-87
X25519:x25519
X-Wing+ML-DSA-44:xwing-ml-dsa-44'
_jwt_lists[9]='account:account key
cluster:cluster key
curve:curve (encryption) key
operator:operator key
server:server key
user:user key'
_jwt_lists[10]='account:account key
cluster:cluster key
operator:operator key
server:server key
user:user key'
_jwt_lists[11]='hex
base64
base64url'
_jwt_lists[12]='sha256:SHA-256
sha384:SHA-384
sha512:SHA-512
sha1:SHA-1\: weak, for legacy webhooks'
_jwt_lists[13]='zsh:native zsh completion (_arguments)
bash:bash 4.2 or later
fish:fish 3 or later'
_jwt_lists[14]='cyclonedx:CycloneDX 1.6 JSON
spdx:SPDX 2.3 JSON'

_jwt_decode() {
  _arguments -s -S \
    '(- *)-h[show usage]' \
    '(- *)--help[show usage]' \
    '(--at)--at=[judge times as at TIME, not now: was the token valid then?]:time\: RFC 3339, epoch seconds, or a duration from now such as -2h: _jwt_type_times' \
    '(--creds)--creds[arguments are NATS-style creds files]' \
    '(--env)--env=[read a token from the environment variable VAR]:environment variable: _jwt_type_env_vars' \
    '(--envelope)--envelope[one JSON object {"header":…,"payload":…} instead of two documents]' \
    '(-x --extract)-x[find the tokens in any text, each labelled with where it was found]' \
    '(-x --extract)--extract[find the tokens in any text, each labelled with where it was found]' \
    '(-f --files)-f[arguments are files containing tokens]' \
    '(-f --files)--files[arguments are files containing tokens]' \
    '(--insecure-http)--insecure-http[allow http:// URLs]' \
    '(--json)--json[plain JSON output]' \
    '(-c --jsonc)-c[JSONC output with // comments]' \
    '(-c --jsonc)--jsonc[JSONC output with // comments]' \
    '(--nats)--nats[NATS JWT: annotate NATS time fields and nkeys]' \
    '(-H --no-header)-H[do not show the JOSE header]' \
    '(-H --no-header)--no-header[do not show the JOSE header]' \
    '(--payload-only)--payload-only[show only the payload]' \
    '(--raw)--raw[print the decoded header and payload bytes exactly, unformatted]' \
    '*--time-field=[additional NumericDate field, as a JSON POINTER]:JSON Pointer such as /nats/expires ('\''*'\'' matches any member): _jwt_type_pointers' \
    '(--tz)--tz=[time ZONE for time comments]:time zone\: UTC, local, or an IANA zone name: _jwt_type_time_zones' \
    '(-u --urls)-u[arguments are URLs to fetch tokens from]' \
    '(-u --urls)--urls[arguments are URLs to fetch tokens from]' \
    '(-v --verbose)-v[report fetches and other actions on stderr]' \
    '(-v --verbose)--verbose[report fetches and other actions on stderr]' \
    '*:token: _jwt_stdin_or _jwt_type_tokens'
}

_jwt_verify() {
  _arguments -s -S \
    '(- *)-h[show usage]' \
    '(- *)--help[show usage]' \
    '*--alg=[accept only this ALG]:algorithm: _jwt_type_algorithms 1 '\'','\''' \
    '(--allow-empty-secret)--allow-empty-secret[allow an empty HMAC secret from --secret-file or a JWK]' \
    '(--allow-none)--allow-none[accept unsigned tokens]' \
    '(--allow-private-hosts)--allow-private-hosts[let --issuer-from-token fetch from loopback, private and link-local hosts]' \
    '(--allow-weak-crypto)--allow-weak-crypto[accept keys below the minimum strength]' \
    '(--at)--at=[judge times as at TIME, not now: was the token valid then?]:time\: RFC 3339, epoch seconds, or a duration from now such as -2h: _jwt_type_times' \
    '*--aud=[require aud to contain AUD]:audience (aud): _jwt_type_audiences' \
    '*--ca=[trust anchors: PEM certificates in FILE]:PEM certificates to trust: _jwt_type_ca_files' \
    '*--ca-name=[with --ca: the leaf certificate must be for NAME, a DNS name, IP address, URI or email address]:name\: DNS name, IP address, URI or email address: _jwt_type_names' \
    '(--creds)--creds[arguments are NATS-style creds files]' \
    '(--dangerous-public-key-secret)--dangerous-public-key-secret[allow an HMAC secret that is a public key or certificate]' \
    '(--diagnose)--diagnose[on failure, try likely mistakes and report what would have verified]' \
    '(--eab-key)--eab-key=[with --profile=acme]:file holding a secret: _jwt_type_secret_files' \
    '(--env)--env=[read a token from the environment variable VAR]:environment variable: _jwt_type_env_vars' \
    '(--envelope)--envelope[one JSON object {"header":…,"payload":…} instead of two documents]' \
    '(-x --extract)-x[find the tokens in any text, each labelled with where it was found]' \
    '(-x --extract)--extract[find the tokens in any text, each labelled with where it was found]' \
    '(-f --files)-f[arguments are files containing tokens]' \
    '(-f --files)--files[arguments are files containing tokens]' \
    '(--ignore-exp)--ignore-exp[do not fail expired tokens]' \
    '(--ignore-unknown-crit)--ignore-unknown-crit[accept "crit" header names this tool does not implement]' \
    '(--insecure-http)--insecure-http[allow http:// URLs]' \
    '(--iss)--iss=[require iss to equal ISS]:issuer (iss): _jwt_type_issuers' \
    '(--issuer)--issuer=[OIDC/OAuth issuer URL: discover its jwks_uri]:OIDC/OAuth issuer URL: _jwt_type_issuer_urls' \
    '(--issuer-from-token)--issuer-from-token[discover keys from the token'\''s own iss]' \
    '*--issuer-nkey=[NATS: the issuer'\''s full public NKEY, or a file of them]:file of public nkeys: _jwt_type_nkeys' \
    '*--issuer-nkey-seed=[NATS: derive the issuer'\''s public key from the nkey seed in FILE]:file holding a secret: _jwt_type_secret_files' \
    '(--json)--json[plain JSON output]' \
    '(-c --jsonc)-c[JSONC output with // comments]' \
    '(-c --jsonc)--jsonc[JSONC output with // comments]' \
    '(--jti)--jti=[require jti to equal JTI exactly]:JWT ID (jti): _jwt_type_jwt_ids' \
    '*--jwks=[JWK Set from URL or file]:JWK Set file: _jwt_type_jwks_sources' \
    '*-k+[key FILE: JWK, JWK Set, PEM or DER]:key file (JWK, JWK Set, PEM or DER): _jwt_type_key_files' \
    '*--key=[key FILE: JWK, JWK Set, PEM or DER]:key file (JWK, JWK Set, PEM or DER): _jwt_type_key_files' \
    '(--kid)--kid=[select keys by this KID instead of the header'\''s kid]:key ID (kid): _jwt_type_kids' \
    '(--leeway)--leeway=[clock skew allowance for exp, nbf and iat, a non-negative DURATION such as 30s]:duration such as 30s, 5m or 1h: _jwt_type_durations' \
    '(--nats)--nats[NATS JWT: annotate NATS time fields and nkeys]' \
    '(--no-cache)--no-cache[do not read or write the HTTP cache]' \
    '(--no-draft-algs)--no-draft-algs[refuse algorithms only defined in Internet-Drafts]' \
    '(-H --no-header)-H[do not show the JOSE header]' \
    '(-H --no-header)--no-header[do not show the JOSE header]' \
    '(--payload)--payload=[the detached payload, exact bytes from FILE, for tokens whose payload segment is empty]:file: _jwt_type_files' \
    '(--payload-only)--payload-only[show only the payload]' \
    '(--profile)--profile=[apply the rules of PROFILE: acme]:profile: _jwt_type_profiles 2' \
    '(-q --quiet)-q[no token output]' \
    '(-q --quiet)--quiet[no token output]' \
    '(--raw)--raw[print the decoded header and payload bytes exactly, unformatted]' \
    '*--require=[require CLAIM to be present]:claim name: _jwt_type_claims' \
    '(--secret-encoding)--secret-encoding=[how the HMAC secret is written]:encoding: _jwt_type_encodings 3' \
    '(--secret-env)--secret-env=[HMAC secret from environment variable VAR]:environment variable: _jwt_type_env_vars' \
    '(--secret-file)--secret-file=[HMAC secret from FILE]:file holding a secret: _jwt_type_secret_files' \
    '(--sub)--sub=[require sub to equal SUB]:subject (sub): _jwt_type_subjects' \
    '*--time-field=[additional NumericDate field, as a JSON POINTER]:JSON Pointer such as /nats/expires ('\''*'\'' matches any member): _jwt_type_pointers' \
    '(--typ)--typ=[require the header TYP, eg at+jwt]:typ value such as JWT or at+jwt: _jwt_type_types' \
    '(--tz)--tz=[time ZONE for time comments]:time zone\: UTC, local, or an IANA zone name: _jwt_type_time_zones' \
    '(-u --urls)-u[arguments are URLs to fetch tokens from]' \
    '(-u --urls)--urls[arguments are URLs to fetch tokens from]' \
    '(-v --verbose)-v[report fetches and other actions on stderr]' \
    '(-v --verbose)--verbose[report fetches and other actions on stderr]' \
    '*:token: _jwt_stdin_or _jwt_type_tokens'
}

_jwt_diff() {
  _arguments -s -S \
    '(- *)-h[show usage]' \
    '(- *)--help[show usage]' \
    '(--creds)--creds[arguments are NATS-style creds files]' \
    '(--env)--env=[read a token from the environment variable VAR]:environment variable: _jwt_type_env_vars' \
    '(-x --extract)-x[find the tokens in any text, each labelled with where it was found]' \
    '(-x --extract)--extract[find the tokens in any text, each labelled with where it was found]' \
    '(-f --files)-f[arguments are files containing tokens]' \
    '(-f --files)--files[arguments are files containing tokens]' \
    '(--insecure-http)--insecure-http[allow http:// URLs]' \
    '(--jq-paths)--jq-paths[write paths as jq expressions instead of JSON Pointers]' \
    '(-j --json)-j[print a JSON array of {"op", "path", "to", "old", "new", "note"}]' \
    '(-j --json)--json[print a JSON array of {"op", "path", "to", "old", "new", "note"}]' \
    '(--nats)--nats[NATS JWT: treat NATS time fields as times]' \
    '(-q --quiet)-q[print nothing]' \
    '(-q --quiet)--quiet[print nothing]' \
    '*--time-field=[additional NumericDate field, as a JSON POINTER]:JSON Pointer such as /nats/expires ('\''*'\'' matches any member): _jwt_type_pointers' \
    '(--tz)--tz=[time ZONE for times]:time zone\: UTC, local, or an IANA zone name: _jwt_type_time_zones' \
    '(-u --urls)-u[arguments are URLs to fetch tokens from]' \
    '(-u --urls)--urls[arguments are URLs to fetch tokens from]' \
    '(-v --verbose)-v[report fetches and other actions on stderr]' \
    '(-v --verbose)--verbose[report fetches and other actions on stderr]' \
    '1:token: _jwt_stdin_or _jwt_type_tokens' \
    '2:token: _jwt_stdin_or _jwt_type_tokens'
}

_jwt_extract() {
  _arguments -s -S \
    '(- *)-h[show usage]' \
    '(- *)--help[show usage]' \
    '(-j --json)-j[print a JSON array of {"label", "token", "notes", "also"} instead]' \
    '(-j --json)--json[print a JSON array of {"label", "token", "notes", "also"} instead]' \
    '*:file: _jwt_stdin_or _jwt_type_files'
}

_jwt_sign() {
  _arguments -s -S \
    '(- *)-h[show usage]' \
    '(- *)--help[show usage]' \
    '(--alg)--alg=[signing ALG]:algorithm: _jwt_type_algorithms 4' \
    '(--allow-empty-secret)--allow-empty-secret[allow an empty HMAC secret from --secret-file or a JWK]' \
    '(--allow-weak-crypto)--allow-weak-crypto[sign with a key below the minimum strength]' \
    '(--any-payload)--any-payload[sign the input bytes exactly, even if not a JSON object]' \
    '(--compact)--compact[minify the JSON payload before signing]' \
    '(--dangerous-embed-private)--dangerous-embed-private[sign a payload or header that holds private key material]' \
    '(--dangerous-public-key-secret)--dangerous-public-key-secret[allow an HMAC secret that is a public key or certificate]' \
    '(--deterministic)--deterministic[ML-DSA/SLH-DSA: deterministic rather than hedged signing]' \
    '(--exp)--exp=[set exp to TIME]:time\: RFC 3339, epoch seconds, or a duration from now such as -2h: _jwt_type_times' \
    '(--header-file)--header-file=[extra protected header members from this JSON object FILE]:JSON file: _jwt_type_json_files' \
    '(--iat)--iat[set iat to now]' \
    '*-k+[key FILE: JWK, JWK Set, PEM or DER]:key file (JWK, JWK Set, PEM or DER): _jwt_type_key_files' \
    '*--key=[key FILE: JWK, JWK Set, PEM or DER]:key file (JWK, JWK Set, PEM or DER): _jwt_type_key_files' \
    '(--kid)--kid=[header KID]:key ID (kid): _jwt_type_kids' \
    '(--nbf)--nbf=[set nbf to TIME]:time\: RFC 3339, epoch seconds, or a duration from now such as -2h: _jwt_type_times' \
    '(--no-kid)--no-kid[omit kid]' \
    '(--no-typ)--no-typ[omit typ]' \
    '(--secret-encoding)--secret-encoding=[how the HMAC secret is written]:encoding: _jwt_type_encodings 3' \
    '(--secret-env)--secret-env=[HMAC secret from environment variable VAR]:environment variable: _jwt_type_env_vars' \
    '(--secret-file)--secret-file=[HMAC secret from FILE]:file holding a secret: _jwt_type_secret_files' \
    '(--typ)--typ=[header TYP]:typ value such as JWT or at+jwt: _jwt_type_types' \
    '1:JSON file: _jwt_stdin_or _jwt_type_json_files'
}

_jwt_keygen() {
  _arguments -s -S \
    '(- *)-h[show usage]' \
    '(- *)--help[show usage]' \
    '(--alg)--alg=[the algorithm the key is for, eg ML-DSA-65, Ed25519, ES256, RS256, HS256]:algorithm: _jwt_type_algorithms 5' \
    '(--allow-weak-crypto)--allow-weak-crypto[allow sizes below the minimum strength]' \
    '(--bits)--bits=[RSA modulus size in BITS]:RSA modulus size in bits: _jwt_type_bits 6' \
    '(--format)--format=[output FORMAT: jwk or pem]:format: _jwt_type_formats 7' \
    '(--kid)--kid=[the KID for JWK output]:key ID (kid): _jwt_type_kids' \
    '(--out)--out=[write the private key to FILE]:new file to write (created 0600; never overwritten): _jwt_type_output_files' \
    '(--public-out)--public-out=[write the public key to FILE]:new file to write (created 0600; never overwritten): _jwt_type_output_files'
}

_jwt_jwk_convert() {
  _arguments -s -S \
    '(- *)-h[show usage]' \
    '(- *)--help[show usage]' \
    '(--format)--format=[output FORMAT: jwk or pem]:format: _jwt_type_formats 7' \
    '(--out)--out=[write to FILE instead of stdout]:new file to write (created 0600; never overwritten): _jwt_type_output_files' \
    '(--private)--private[keep private key material]' \
    '1:key file (JWK, JWK Set, PEM or DER): _jwt_stdin_or _jwt_type_key_files'
}

_jwt_jwk_public() {
  _arguments -s -S \
    '(- *)-h[show usage]' \
    '(- *)--help[show usage]' \
    '(--format)--format=[output FORMAT: jwk or pem]:format: _jwt_type_formats 7' \
    '(--out)--out=[write to FILE instead of stdout]:new file to write (created 0600; never overwritten): _jwt_type_output_files' \
    '1:key file (JWK, JWK Set, PEM or DER): _jwt_stdin_or _jwt_type_key_files'
}

_jwt_jwk_thumbprint() {
  _arguments -s -S \
    '(- *)-h[show usage]' \
    '(- *)--help[show usage]' \
    '1:key file (JWK, JWK Set, PEM or DER): _jwt_stdin_or _jwt_type_key_files'
}

_jwt_jwk() {
  local curcontext="$curcontext" state line ret=1
  typeset -A opt_args
  local -a subs=(
    'convert:convert keys between JWK and PEM'
    'public:strip private material from keys'
    'thumbprint:print each key'\''s RFC 7638 thumbprint'
  )
  _arguments -C '(- *)-h[show usage]' '(- *)--help[show usage]' \
    '1: :{_describe -t commands "jwk sub-command" subs}' \
    '*:: :->args' && ret=0
  case $state in
    args)
      curcontext="${curcontext%:*:*}:jwt-jwk-$words[1]:"
      case $words[1] in
        convert) _jwt_jwk_convert && ret=0 ;;
        public) _jwt_jwk_public && ret=0 ;;
        thumbprint) _jwt_jwk_thumbprint && ret=0 ;;
      esac
      ;;
  esac
  return ret
}

_jwt_jwks_show() {
  _arguments -s -S \
    '(- *)-h[show usage]' \
    '(- *)--help[show usage]' \
    '(--insecure-http)--insecure-http[allow http:// URLs]' \
    '(--issuer)--issuer=[discover the key set of this OIDC/OAuth issuer URL]:OIDC/OAuth issuer URL: _jwt_type_issuer_urls' \
    '(--json)--json[plain JSON output]' \
    '(-c --jsonc)-c[JSONC output with // comments]' \
    '(-c --jsonc)--jsonc[JSONC output with // comments]' \
    '(--no-cache)--no-cache[do not read or write the HTTP cache]' \
    '(--show-private)--show-private[show private key members instead of redacting them]' \
    '(-v --verbose)-v[report fetches on stderr]' \
    '(-v --verbose)--verbose[report fetches on stderr]' \
    '1:JWK Set file: _jwt_stdin_or _jwt_type_jwks_sources'
}

_jwt_jwks() {
  local curcontext="$curcontext" state line ret=1
  typeset -A opt_args
  local -a subs=(
    'show:show a JWK Set with each key annotated'
  )
  _arguments -C '(- *)-h[show usage]' '(- *)--help[show usage]' \
    '1: :{_describe -t commands "jwks sub-command" subs}' \
    '*:: :->args' && ret=0
  case $state in
    args)
      curcontext="${curcontext%:*:*}:jwt-jwks-$words[1]:"
      case $words[1] in
        show) _jwt_jwks_show && ret=0 ;;
      esac
      ;;
  esac
  return ret
}

_jwt_nkey_export() {
  _arguments -s -S \
    '(- *)-h[show usage]' \
    '(- *)--help[show usage]' \
    '(--format)--format=[output FORMAT: jwk or pem]:format: _jwt_type_formats 7' \
    '(--kid)--kid=[the KID for JWK output]:key ID (kid): _jwt_type_kids' \
    '(--out)--out=[write to FILE instead of stdout]:new file to write (created 0600; never overwritten): _jwt_type_output_files' \
    '(--private)--private[write private keys for seeds]' \
    '1:file of nkeys or seeds: _jwt_stdin_or _jwt_type_nkey_files'
}

_jwt_nkey_gen() {
  _arguments -s -S \
    '(- *)-h[show usage]' \
    '(- *)--help[show usage]' \
    '(--alg)--alg=[the algorithm: Ed25519, ML-DSA-44, ML-DSA-65 or ML-DSA-87]:algorithm: _jwt_type_algorithms 8' \
    '(--out)--out=[write the seed to FILE instead of stdout]:new file to write (created 0600; never overwritten): _jwt_type_output_files' \
    '(--public-out)--public-out=[write the public key to FILE]:new file to write (created 0600; never overwritten): _jwt_type_output_files' \
    '1:nkey role: _jwt_type_roles 9'
}

_jwt_nkey_import() {
  _arguments -s -S \
    '(- *)-h[show usage]' \
    '(- *)--help[show usage]' \
    '(--out)--out=[write to FILE instead of stdout]:new file to write (created 0600; never overwritten): _jwt_type_output_files' \
    '(--private)--private[write the seed of a private key]' \
    '(--role)--role=[nkey ROLE: operator, account, user, server or cluster]:nkey role: _jwt_type_roles 10' \
    '1:key file (JWK, JWK Set, PEM or DER): _jwt_stdin_or _jwt_type_key_files'
}

_jwt_nkey_inspect() {
  _arguments -s -S \
    '(- *)-h[show usage]' \
    '(- *)--help[show usage]' \
    '1:file of public nkeys: _jwt_stdin_or _jwt_type_nkeys'
}

_jwt_nkey_public() {
  _arguments -s -S \
    '(- *)-h[show usage]' \
    '(- *)--help[show usage]' \
    '(--id)--id[print the ID]' \
    '1:file of public nkeys: _jwt_stdin_or _jwt_type_nkeys'
}

_jwt_nkey() {
  local curcontext="$curcontext" state line ret=1
  typeset -A opt_args
  local -a subs=(
    'export:write signing nkeys as JWK or PEM'
    'gen:make an nkey pair'
    'import:turn a JWK, PEM or DER key into an nkey'
    'inspect:describe each key\: kind, role, algorithm, ID'
    'public:print the full public key of each nkey'
  )
  _arguments -C '(- *)-h[show usage]' '(- *)--help[show usage]' \
    '1: :{_describe -t commands "nkey sub-command" subs}' \
    '*:: :->args' && ret=0
  case $state in
    args)
      curcontext="${curcontext%:*:*}:jwt-nkey-$words[1]:"
      case $words[1] in
        export) _jwt_nkey_export && ret=0 ;;
        gen) _jwt_nkey_gen && ret=0 ;;
        import) _jwt_nkey_import && ret=0 ;;
        inspect) _jwt_nkey_inspect && ret=0 ;;
        public) _jwt_nkey_public && ret=0 ;;
      esac
      ;;
  esac
  return ret
}

_jwt_hmac() {
  _arguments -s -S \
    '(- *)-h[show usage]' \
    '(- *)--help[show usage]' \
    '(--allow-empty-secret)--allow-empty-secret[allow an empty secret from --secret-file]' \
    '(--diagnose)--diagnose[on a mismatch, try likely mistakes and report what would match]' \
    '(--expect)--expect=[check against this SIGNATURE rather than print one]:signature\: hex or base64, or the service'\''s header: _jwt_type_signatures' \
    '(--format)--format=[output FORMAT: hex, base64 or base64url]:format: _jwt_type_formats 11' \
    '(--github)--github[GitHub webhooks: X-Hub-Signature-256]' \
    '(--hash)--hash=[the HASH: sha256, sha384, sha512, or sha1]:hash: _jwt_type_hashes 12' \
    '(-q --quiet)-q[with --expect: print nothing]' \
    '(-q --quiet)--quiet[with --expect: print nothing]' \
    '(--secret-encoding)--secret-encoding=[how the secret is written: raw, base64, base64url or hex]:encoding: _jwt_type_encodings 3' \
    '(--secret-env)--secret-env=[the secret, from environment variable VAR]:environment variable: _jwt_type_env_vars' \
    '(--secret-file)--secret-file=[the secret, from FILE]:file holding a secret: _jwt_type_secret_files' \
    '(--slack)--slack[Slack request signing: X-Slack-Signature]' \
    '(--stripe)--stripe[Stripe webhooks: Stripe-Signature]' \
    '(--timestamp)--timestamp=[the signed TIMESTAMP, epoch seconds or now]:timestamp\: epoch seconds, or now: _jwt_type_timestamps' \
    '(--tolerance)--tolerance=[with a timestamp: how far from now it may be, a DURATION]:duration such as 30s, 5m or 1h: _jwt_type_durations' \
    '1:file: _jwt_stdin_or _jwt_type_files'
}

_jwt_acme_keyauth() {
  _arguments -s -S \
    '(- *)-h[show usage]' \
    '(- *)--help[show usage]' \
    '(--json)--json[plain JSON output]' \
    '(-c --jsonc)-c[JSONC output with // comments]' \
    '(-c --jsonc)--jsonc[JSONC output with // comments]' \
    '(--token)--token=[the challenge TOKEN from the CA]:ACME challenge token: _jwt_type_acme_tokens' \
    '1:key file (JWK, JWK Set, PEM or DER): _jwt_stdin_or _jwt_type_key_files'
}

_jwt_acme() {
  local curcontext="$curcontext" state line ret=1
  typeset -A opt_args
  local -a subs=(
    'keyauth:key authorization and challenge values for a token'
  )
  _arguments -C '(- *)-h[show usage]' '(- *)--help[show usage]' \
    '1: :{_describe -t commands "acme sub-command" subs}' \
    '*:: :->args' && ret=0
  case $state in
    args)
      curcontext="${curcontext%:*:*}:jwt-acme-$words[1]:"
      case $words[1] in
        keyauth) _jwt_acme_keyauth && ret=0 ;;
      esac
      ;;
  esac
  return ret
}

_jwt_cert_show() {
  _arguments -s -S \
    '(- *)-h[show usage]' \
    '(- *)--help[show usage]' \
    '(--json)--json[plain JSON output]' \
    '(-c --jsonc)-c[JSONC output with // comments]' \
    '(-c --jsonc)--jsonc[JSONC output with // comments]' \
    '(--pem)--pem[write the certificates as PEM]' \
    '(--tz)--tz=[time ZONE for times]:time zone\: UTC, local, or an IANA zone name: _jwt_type_time_zones' \
    '*:certificate file (PEM or DER, a JWK or JWK Set with x5c, or a token): _jwt_stdin_or _jwt_type_cert_files'
}

_jwt_cert() {
  local curcontext="$curcontext" state line ret=1
  typeset -A opt_args
  local -a subs=(
    'show:describe certificates\: thumbprints, pins, the chain'
  )
  _arguments -C '(- *)-h[show usage]' '(- *)--help[show usage]' \
    '1: :{_describe -t commands "cert sub-command" subs}' \
    '*:: :->args' && ret=0
  case $state in
    args)
      curcontext="${curcontext%:*:*}:jwt-cert-$words[1]:"
      case $words[1] in
        show) _jwt_cert_show && ret=0 ;;
      esac
      ;;
  esac
  return ret
}

_jwt_time() {
  _arguments -s -S \
    '(- *)-h[show usage]' \
    '(- *)--help[show usage]' \
    '(-e --epoch)-e[print only epoch seconds]' \
    '(-e --epoch)--epoch[print only epoch seconds]' \
    '(--ms)--ms[read numbers as milliseconds since the epoch]' \
    '(-r --rfc3339)-r[print only the RFC 3339 time]' \
    '(-r --rfc3339)--rfc3339[print only the RFC 3339 time]' \
    '(--tz)--tz=[time ZONE for RFC 3339 output]:time zone\: UTC, local, or an IANA zone name: _jwt_type_time_zones' \
    '*:time\: RFC 3339, epoch seconds, or a duration from now such as -2h: _jwt_type_times'
}

_jwt_base64url() {
  _arguments -s -S \
    '(- *)-h[show usage]' \
    '(- *)--help[show usage]' \
    '(-d --decode)-d[decode instead of encode]' \
    '(-d --decode)--decode[decode instead of encode]' \
    '(--pad)--pad[encode: add '\''='\'' padding]' \
    '(--pem)--pem=[encode: write PEM armour with this LABEL, such as CERTIFICATE]:PEM label such as CERTIFICATE: _jwt_type_labels' \
    '(--std)--std[use the standard base64 alphabet instead of base64url]' \
    '(--strict)--strict[decode: reject whitespace, the other alphabet and non-canonical endings, and padding unless --pad]' \
    '(--wrap)--wrap=[encode: wrap lines at N characters]:number: _jwt_type_numbers' \
    '1:file: _jwt_stdin_or _jwt_type_files'
}

_jwt_completion() {
  _arguments -s -S \
    '(- *)-h[show usage]' \
    '(- *)--help[show usage]' \
    '1:shell: _jwt_type_shells 13'
}

_jwt_version() {
  _arguments -s -S \
    '(- *)-h[show usage]' \
    '(- *)--help[show usage]' \
    '(-j --json)-j[JSON for tools]' \
    '(-j --json)--json[JSON for tools]' \
    '(--sbom)--sbom=[write an SBOM in FORMAT: cyclonedx or spdx]:format: _jwt_type_formats 14'
}

_jwt_help() {
  _arguments -s -S \
    '(- *)-h[show usage]' \
    '(- *)--help[show usage]' \
    '1:command or help topic: _jwt_type_help_topics' \
    '2:command or help topic: _jwt_type_help_topics'
}

_jwt() {
  local curcontext="$curcontext" state line ret=1
  typeset -A opt_args
  _arguments -C \
    '(- *)'{-h,--help}'[show the commands]' \
    '1: :_jwt_commands' \
    '*:: :->args' && ret=0
  case $state in
    args)
      curcontext="${curcontext%:*:*}:jwt-$words[1]:"
      case $words[1] in
        decode|show) _jwt_decode && ret=0 ;;
        verify) _jwt_verify && ret=0 ;;
        diff) _jwt_diff && ret=0 ;;
        extract) _jwt_extract && ret=0 ;;
        sign) _jwt_sign && ret=0 ;;
        keygen) _jwt_keygen && ret=0 ;;
        jwk) _jwt_jwk && ret=0 ;;
        jwks) _jwt_jwks && ret=0 ;;
        nkey) _jwt_nkey && ret=0 ;;
        hmac) _jwt_hmac && ret=0 ;;
        acme) _jwt_acme && ret=0 ;;
        cert) _jwt_cert && ret=0 ;;
        time) _jwt_time && ret=0 ;;
        base64url|b64u) _jwt_base64url && ret=0 ;;
        completion) _jwt_completion && ret=0 ;;
        version) _jwt_version && ret=0 ;;
        help) _jwt_help && ret=0 ;;
        *) _message 'no such command: see jwt help' ;;
      esac
      ;;
  esac
  return ret
}

if [[ $zsh_eval_context[-1] == loadautofunc ]]; then
  _jwt "$@"
else
  compdef _jwt jwt
fi
