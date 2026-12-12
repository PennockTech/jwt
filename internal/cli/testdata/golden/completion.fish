# fish completion for jwt (devel), written by 'jwt completion fish'.
#
# Install as ~/.config/fish/completions/jwt.fish, or load it into a
# running shell with: jwt completion fish | source
#
# Each kind of value completes through a
# function __jwt_type_TAG, defined below only if it is not defined
# already: define your own first to change one.  Nothing here runs jwt:
# everything is generated into this file.

function __jwt_commands
    printf '%s\t%s\n' \
        'decode' 'show a token\'s header and claims (never verifies)' \
        'show' 'the same as decode' \
        'verify' 'verify a token\'s signature and claims' \
        'diff' 'compare two tokens, with the path to each difference' \
        'extract' 'find tokens in HTTP headers, cookies, curl output, URLs, JSON' \
        'sign' 'sign a JSON payload (stdin or file) and print the token' \
        'keygen' 'generate a signing key (JWK or PEM)' \
        'jwk' 'thumbprint, public, convert: work with JWKs and PEM keys' \
        'jwks' 'show a JWK Set (file, URL or issuer) with annotations' \
        'nkey' 'gen, public, inspect, export, import: work with NATS nkeys' \
        'hmac' 'compute or check an HMAC (webhooks: GitHub, Stripe, Slack)' \
        'acme' 'keyauth: ACME key authorizations and challenge values' \
        'cert' 'show certificates (PEM, DER, x5c) with thumbprints and pins' \
        'time' 'convert times: epoch seconds, RFC 3339, durations from now' \
        'base64url' 'base64url (or base64/PEM) encode and decode' \
        'b64u' 'the same as base64url' \
        'completion' 'completion zsh|bash|fish: write a shell completion script' \
        'version' 'show the version (--json for tools, --sbom for an SBOM)' \
        'help' 'help [COMMAND|TOPIC]: a command\'s options, or a topic (jwt help topics)'
end

function __jwt_topics
    printf '%s\t%s\n' \
        'topics' 'this list' \
        'algorithms' 'the algorithms jwt signs and verifies, and nkey algorithms' \
        'exit-codes' 'what each exit status means' \
        'input' 'ways to give jwt a token' \
        'secrets' 'how secrets are read, kept out of output, and erased' \
        'skill' 'an Agent Skill (SKILL.md) for AI agents that use jwt'
end

# __jwt_canon NAME: the command an alias names.
function __jwt_canon
    switch $argv[1]
        case 'show'
            echo 'decode'
        case 'b64u'
            echo 'base64url'
        case '*'
            echo $argv[1]
    end
end

# __jwt_subs NAME: the sub-commands of a command that has them.
function __jwt_subs
    switch $argv[1]
        case 'jwk'
            printf '%s\t%s\n' 'convert' 'convert keys between JWK and PEM' 'public' 'strip private material from keys' 'thumbprint' 'print each key\'s RFC 7638 thumbprint'
        case 'jwks'
            printf '%s\t%s\n' 'show' 'show a JWK Set with each key annotated'
        case 'nkey'
            printf '%s\t%s\n' 'export' 'write signing nkeys as JWK or PEM' 'gen' 'make an nkey pair' 'import' 'turn a JWK, PEM or DER key into an nkey' 'inspect' 'describe each key: kind, role, algorithm, ID' 'public' 'print the full public key of each nkey'
        case 'acme'
            printf '%s\t%s\n' 'keyauth' 'key authorization and challenge values for a token'
        case 'cert'
            printf '%s\t%s\n' 'show' 'describe certificates: thumbprints, pins, the chain'
        case '*'
            return 1
    end
end

# __jwt_spec PATH: load the options and operands of a command.
function __jwt_spec
    set -g __jwt_names -h --help
    set -g __jwt_other --help -h
    set -g __jwt_vals '' ''
    set -g __jwt_rep 0 0
    set -g __jwt_descs 'show usage' 'show usage'
    switch $argv[1]
        case 'decode' 'show'
            __jwt_opt '' '--at' 'times' 0 'judge times as at TIME, not now: was the token valid then?'
            __jwt_opt '' '--creds' '' 0 'arguments are NATS-style creds files'
            __jwt_opt '' '--env' 'env-vars' 0 'read a token from the environment variable VAR'
            __jwt_opt '' '--envelope' '' 0 'one JSON object {"header":…,"payload":…} instead of two documents'
            __jwt_opt '-x' '--extract' '' 0 'find the tokens in any text, each labelled with where it was found'
            __jwt_opt '-f' '--files' '' 0 'arguments are files containing tokens'
            __jwt_opt '' '--insecure-http' '' 0 'allow http:// URLs'
            __jwt_opt '' '--json' '' 0 'plain JSON output'
            __jwt_opt '-c' '--jsonc' '' 0 'JSONC output with // comments'
            __jwt_opt '' '--nats' '' 0 'NATS JWT: annotate NATS time fields and nkeys'
            __jwt_opt '-H' '--no-header' '' 0 'do not show the JOSE header'
            __jwt_opt '' '--payload-only' '' 0 'show only the payload'
            __jwt_opt '' '--raw' '' 0 'print the decoded header and payload bytes exactly, unformatted'
            __jwt_opt '' '--time-field' 'pointers' 1 'additional NumericDate field, as a JSON POINTER'
            __jwt_opt '' '--tz' 'time-zones' 0 'time ZONE for time comments'
            __jwt_opt '-u' '--urls' '' 0 'arguments are URLs to fetch tokens from'
            __jwt_opt '-v' '--verbose' '' 0 'report fetches and other actions on stderr'
            set -g __jwt_op tokens -1 1 0
        case 'verify'
            __jwt_opt '' '--alg' 'algorithms 1 ,' 1 'accept only this ALG'
            __jwt_opt '' '--allow-empty-secret' '' 0 'allow an empty HMAC secret from --secret-file or a JWK'
            __jwt_opt '' '--allow-none' '' 0 'accept unsigned tokens'
            __jwt_opt '' '--allow-private-hosts' '' 0 'let --issuer-from-token fetch from loopback, private and link-local hosts'
            __jwt_opt '' '--allow-weak-crypto' '' 0 'accept keys below the minimum strength'
            __jwt_opt '' '--at' 'times' 0 'judge times as at TIME, not now: was the token valid then?'
            __jwt_opt '' '--aud' 'audiences' 1 'require aud to contain AUD'
            __jwt_opt '' '--ca' 'ca-files' 1 'trust anchors: PEM certificates in FILE'
            __jwt_opt '' '--ca-name' 'names' 1 'with --ca: the leaf certificate must be for NAME, a DNS name, IP address, URI or email address'
            __jwt_opt '' '--creds' '' 0 'arguments are NATS-style creds files'
            __jwt_opt '' '--dangerous-public-key-secret' '' 0 'allow an HMAC secret that is a public key or certificate'
            __jwt_opt '' '--diagnose' '' 0 'on failure, try likely mistakes and report what would have verified'
            __jwt_opt '' '--eab-key' 'secret-files' 0 'with --profile=acme'
            __jwt_opt '' '--env' 'env-vars' 0 'read a token from the environment variable VAR'
            __jwt_opt '' '--envelope' '' 0 'one JSON object {"header":…,"payload":…} instead of two documents'
            __jwt_opt '-x' '--extract' '' 0 'find the tokens in any text, each labelled with where it was found'
            __jwt_opt '-f' '--files' '' 0 'arguments are files containing tokens'
            __jwt_opt '' '--ignore-exp' '' 0 'do not fail expired tokens'
            __jwt_opt '' '--ignore-unknown-crit' '' 0 'accept "crit" header names this tool does not implement'
            __jwt_opt '' '--insecure-http' '' 0 'allow http:// URLs'
            __jwt_opt '' '--iss' 'issuers' 0 'require iss to equal ISS'
            __jwt_opt '' '--issuer' 'issuer-urls' 0 'OIDC/OAuth issuer URL: discover its jwks_uri'
            __jwt_opt '' '--issuer-from-token' '' 0 'discover keys from the token\'s own iss'
            __jwt_opt '' '--issuer-nkey' 'nkeys' 1 'NATS: the issuer\'s full public NKEY, or a file of them'
            __jwt_opt '' '--issuer-nkey-seed' 'secret-files' 1 'NATS: derive the issuer\'s public key from the nkey seed in FILE'
            __jwt_opt '' '--json' '' 0 'plain JSON output'
            __jwt_opt '-c' '--jsonc' '' 0 'JSONC output with // comments'
            __jwt_opt '' '--jti' 'jwt-ids' 0 'require jti to equal JTI exactly'
            __jwt_opt '' '--jwks' 'jwks-sources' 1 'JWK Set from URL or file'
            __jwt_opt '-k' '--key' 'key-files' 1 'key FILE: JWK, JWK Set, PEM or DER'
            __jwt_opt '' '--kid' 'kids' 0 'select keys by this KID instead of the header\'s kid'
            __jwt_opt '' '--leeway' 'durations' 0 'clock skew allowance for exp, nbf and iat, a non-negative DURATION such as 30s'
            __jwt_opt '' '--nats' '' 0 'NATS JWT: annotate NATS time fields and nkeys'
            __jwt_opt '' '--no-cache' '' 0 'do not read or write the HTTP cache'
            __jwt_opt '' '--no-draft-algs' '' 0 'refuse algorithms only defined in Internet-Drafts'
            __jwt_opt '-H' '--no-header' '' 0 'do not show the JOSE header'
            __jwt_opt '' '--payload' 'files' 0 'the detached payload, exact bytes from FILE, for tokens whose payload segment is empty'
            __jwt_opt '' '--payload-only' '' 0 'show only the payload'
            __jwt_opt '' '--profile' 'profiles 2' 0 'apply the rules of PROFILE: acme'
            __jwt_opt '-q' '--quiet' '' 0 'no token output'
            __jwt_opt '' '--raw' '' 0 'print the decoded header and payload bytes exactly, unformatted'
            __jwt_opt '' '--require' 'claims' 1 'require CLAIM to be present'
            __jwt_opt '' '--secret-encoding' 'encodings 3' 0 'how the HMAC secret is written'
            __jwt_opt '' '--secret-env' 'env-vars' 0 'HMAC secret from environment variable VAR'
            __jwt_opt '' '--secret-file' 'secret-files' 0 'HMAC secret from FILE'
            __jwt_opt '' '--sub' 'subjects' 0 'require sub to equal SUB'
            __jwt_opt '' '--time-field' 'pointers' 1 'additional NumericDate field, as a JSON POINTER'
            __jwt_opt '' '--typ' 'types' 0 'require the header TYP, eg at+jwt'
            __jwt_opt '' '--tz' 'time-zones' 0 'time ZONE for time comments'
            __jwt_opt '-u' '--urls' '' 0 'arguments are URLs to fetch tokens from'
            __jwt_opt '-v' '--verbose' '' 0 'report fetches and other actions on stderr'
            set -g __jwt_op tokens -1 1 0
        case 'diff'
            __jwt_opt '' '--creds' '' 0 'arguments are NATS-style creds files'
            __jwt_opt '' '--env' 'env-vars' 0 'read a token from the environment variable VAR'
            __jwt_opt '-x' '--extract' '' 0 'find the tokens in any text, each labelled with where it was found'
            __jwt_opt '-f' '--files' '' 0 'arguments are files containing tokens'
            __jwt_opt '' '--insecure-http' '' 0 'allow http:// URLs'
            __jwt_opt '' '--jq-paths' '' 0 'write paths as jq expressions instead of JSON Pointers'
            __jwt_opt '-j' '--json' '' 0 'print a JSON array of {"op", "path", "to", "old", "new", "note"}'
            __jwt_opt '' '--nats' '' 0 'NATS JWT: treat NATS time fields as times'
            __jwt_opt '-q' '--quiet' '' 0 'print nothing'
            __jwt_opt '' '--time-field' 'pointers' 1 'additional NumericDate field, as a JSON POINTER'
            __jwt_opt '' '--tz' 'time-zones' 0 'time ZONE for times'
            __jwt_opt '-u' '--urls' '' 0 'arguments are URLs to fetch tokens from'
            __jwt_opt '-v' '--verbose' '' 0 'report fetches and other actions on stderr'
            set -g __jwt_op tokens 2 1 0
        case 'extract'
            __jwt_opt '-j' '--json' '' 0 'print a JSON array of {"label", "token", "notes", "also"} instead'
            set -g __jwt_op files -1 1 0
        case 'sign'
            __jwt_opt '' '--alg' 'algorithms 4' 0 'signing ALG'
            __jwt_opt '' '--allow-empty-secret' '' 0 'allow an empty HMAC secret from --secret-file or a JWK'
            __jwt_opt '' '--allow-weak-crypto' '' 0 'sign with a key below the minimum strength'
            __jwt_opt '' '--any-payload' '' 0 'sign the input bytes exactly, even if not a JSON object'
            __jwt_opt '' '--compact' '' 0 'minify the JSON payload before signing'
            __jwt_opt '' '--dangerous-embed-private' '' 0 'sign a payload or header that holds private key material'
            __jwt_opt '' '--dangerous-public-key-secret' '' 0 'allow an HMAC secret that is a public key or certificate'
            __jwt_opt '' '--deterministic' '' 0 'ML-DSA/SLH-DSA: deterministic rather than hedged signing'
            __jwt_opt '' '--exp' 'times' 0 'set exp to TIME'
            __jwt_opt '' '--header-file' 'json-files' 0 'extra protected header members from this JSON object FILE'
            __jwt_opt '' '--iat' '' 0 'set iat to now'
            __jwt_opt '-k' '--key' 'key-files' 1 'key FILE: JWK, JWK Set, PEM or DER'
            __jwt_opt '' '--kid' 'kids' 0 'header KID'
            __jwt_opt '' '--nbf' 'times' 0 'set nbf to TIME'
            __jwt_opt '' '--no-kid' '' 0 'omit kid'
            __jwt_opt '' '--no-typ' '' 0 'omit typ'
            __jwt_opt '' '--secret-encoding' 'encodings 3' 0 'how the HMAC secret is written'
            __jwt_opt '' '--secret-env' 'env-vars' 0 'HMAC secret from environment variable VAR'
            __jwt_opt '' '--secret-file' 'secret-files' 0 'HMAC secret from FILE'
            __jwt_opt '' '--typ' 'types' 0 'header TYP'
            set -g __jwt_op json-files 1 1 0
        case 'keygen'
            __jwt_opt '' '--alg' 'algorithms 5' 0 'the algorithm the key is for, eg ML-DSA-65, Ed25519, ES256, RS256, HS256'
            __jwt_opt '' '--allow-weak-crypto' '' 0 'allow sizes below the minimum strength'
            __jwt_opt '' '--bits' 'bits 6' 0 'RSA modulus size in BITS'
            __jwt_opt '' '--format' 'formats 7' 0 'output FORMAT: jwk or pem'
            __jwt_opt '' '--kid' 'kids' 0 'the KID for JWK output'
            __jwt_opt '' '--out' 'output-files' 0 'write the private key to FILE'
            __jwt_opt '' '--public-out' 'output-files' 0 'write the public key to FILE'
            set -g __jwt_op none 0 0 0
        case 'jwk convert'
            __jwt_opt '' '--format' 'formats 7' 0 'output FORMAT: jwk or pem'
            __jwt_opt '' '--out' 'output-files' 0 'write to FILE instead of stdout'
            __jwt_opt '' '--private' '' 0 'keep private key material'
            set -g __jwt_op key-files 1 1 0
        case 'jwk public'
            __jwt_opt '' '--format' 'formats 7' 0 'output FORMAT: jwk or pem'
            __jwt_opt '' '--out' 'output-files' 0 'write to FILE instead of stdout'
            set -g __jwt_op key-files 1 1 0
        case 'jwk thumbprint'
            set -g __jwt_op key-files 1 1 0
        case 'jwks show'
            __jwt_opt '' '--insecure-http' '' 0 'allow http:// URLs'
            __jwt_opt '' '--issuer' 'issuer-urls' 0 'discover the key set of this OIDC/OAuth issuer URL'
            __jwt_opt '' '--json' '' 0 'plain JSON output'
            __jwt_opt '-c' '--jsonc' '' 0 'JSONC output with // comments'
            __jwt_opt '' '--no-cache' '' 0 'do not read or write the HTTP cache'
            __jwt_opt '' '--show-private' '' 0 'show private key members instead of redacting them'
            __jwt_opt '-v' '--verbose' '' 0 'report fetches on stderr'
            set -g __jwt_op jwks-sources 1 1 0
        case 'nkey export'
            __jwt_opt '' '--format' 'formats 7' 0 'output FORMAT: jwk or pem'
            __jwt_opt '' '--kid' 'kids' 0 'the KID for JWK output'
            __jwt_opt '' '--out' 'output-files' 0 'write to FILE instead of stdout'
            __jwt_opt '' '--private' '' 0 'write private keys for seeds'
            set -g __jwt_op nkey-files 1 1 0
        case 'nkey gen'
            __jwt_opt '' '--alg' 'algorithms 8' 0 'the algorithm: Ed25519, ML-DSA-44, ML-DSA-65 or ML-DSA-87'
            __jwt_opt '' '--out' 'output-files' 0 'write the seed to FILE instead of stdout'
            __jwt_opt '' '--public-out' 'output-files' 0 'write the public key to FILE'
            set -g __jwt_op roles 1 0 9
        case 'nkey import'
            __jwt_opt '' '--out' 'output-files' 0 'write to FILE instead of stdout'
            __jwt_opt '' '--private' '' 0 'write the seed of a private key'
            __jwt_opt '' '--role' 'roles 10' 0 'nkey ROLE: operator, account, user, server or cluster'
            set -g __jwt_op key-files 1 1 0
        case 'nkey inspect'
            set -g __jwt_op nkeys 1 1 0
        case 'nkey public'
            __jwt_opt '' '--id' '' 0 'print the ID'
            set -g __jwt_op nkeys 1 1 0
        case 'hmac'
            __jwt_opt '' '--allow-empty-secret' '' 0 'allow an empty secret from --secret-file'
            __jwt_opt '' '--diagnose' '' 0 'on a mismatch, try likely mistakes and report what would match'
            __jwt_opt '' '--expect' 'signatures' 0 'check against this SIGNATURE rather than print one'
            __jwt_opt '' '--format' 'formats 11' 0 'output FORMAT: hex, base64 or base64url'
            __jwt_opt '' '--github' '' 0 'GitHub webhooks: X-Hub-Signature-256'
            __jwt_opt '' '--hash' 'hashes 12' 0 'the HASH: sha256, sha384, sha512, or sha1'
            __jwt_opt '-q' '--quiet' '' 0 'with --expect: print nothing'
            __jwt_opt '' '--secret-encoding' 'encodings 3' 0 'how the secret is written: raw, base64, base64url or hex'
            __jwt_opt '' '--secret-env' 'env-vars' 0 'the secret, from environment variable VAR'
            __jwt_opt '' '--secret-file' 'secret-files' 0 'the secret, from FILE'
            __jwt_opt '' '--slack' '' 0 'Slack request signing: X-Slack-Signature'
            __jwt_opt '' '--stripe' '' 0 'Stripe webhooks: Stripe-Signature'
            __jwt_opt '' '--timestamp' 'timestamps' 0 'the signed TIMESTAMP, epoch seconds or now'
            __jwt_opt '' '--tolerance' 'durations' 0 'with a timestamp: how far from now it may be, a DURATION'
            set -g __jwt_op files 1 1 0
        case 'acme keyauth'
            __jwt_opt '' '--json' '' 0 'plain JSON output'
            __jwt_opt '-c' '--jsonc' '' 0 'JSONC output with // comments'
            __jwt_opt '' '--token' 'acme-tokens' 0 'the challenge TOKEN from the CA'
            set -g __jwt_op key-files 1 1 0
        case 'cert show'
            __jwt_opt '' '--json' '' 0 'plain JSON output'
            __jwt_opt '-c' '--jsonc' '' 0 'JSONC output with // comments'
            __jwt_opt '' '--pem' '' 0 'write the certificates as PEM'
            __jwt_opt '' '--tz' 'time-zones' 0 'time ZONE for times'
            set -g __jwt_op cert-files -1 1 0
        case 'time'
            __jwt_opt '-e' '--epoch' '' 0 'print only epoch seconds'
            __jwt_opt '' '--ms' '' 0 'read numbers as milliseconds since the epoch'
            __jwt_opt '-r' '--rfc3339' '' 0 'print only the RFC 3339 time'
            __jwt_opt '' '--tz' 'time-zones' 0 'time ZONE for RFC 3339 output'
            set -g __jwt_op times -1 0 0
        case 'base64url' 'b64u'
            __jwt_opt '-d' '--decode' '' 0 'decode instead of encode'
            __jwt_opt '' '--pad' '' 0 'encode: add \'=\' padding'
            __jwt_opt '' '--pem' 'labels' 0 'encode: write PEM armour with this LABEL, such as CERTIFICATE'
            __jwt_opt '' '--std' '' 0 'use the standard base64 alphabet instead of base64url'
            __jwt_opt '' '--strict' '' 0 'decode: reject whitespace, the other alphabet and non-canonical endings, and padding unless --pad'
            __jwt_opt '' '--wrap' 'numbers' 0 'encode: wrap lines at N characters'
            set -g __jwt_op files 1 1 0
        case 'completion'
            set -g __jwt_op shells 1 0 13
        case 'version'
            __jwt_opt '-j' '--json' '' 0 'JSON for tools'
            __jwt_opt '' '--sbom' 'formats 14' 0 'write an SBOM in FORMAT: cyclonedx or spdx'
            set -g __jwt_op none 0 0 0
        case 'help'
            set -g __jwt_op help-topics 2 0 0
        case '*'
            return 1
    end
end

# __jwt_list N: the values of list N, each with its description.
function __jwt_list
    switch $argv[1]
        case 1
            printf '%s\t%s\n' 'none' 'none' 'ES256' 'ECDSA P-256' 'ES384' 'ECDSA P-384' 'ES512' 'ECDSA P-521' 'ES256K' 'ECDSA secp256k1' 'Ed25519' 'EdDSA Ed25519' 'Ed448' 'EdDSA Ed448' 'EdDSA' 'EdDSA (deprecated)' 'ed25519-nkey' 'EdDSA Ed25519 (private use)' 'ed25519' 'EdDSA Ed25519 (private use)' 'HS256' 'HMAC SHA-256' 'HS384' 'HMAC SHA-384' 'HS512' 'HMAC SHA-512' 'ML-DSA-44' 'ML-DSA' 'ML-DSA-65' 'ML-DSA' 'ML-DSA-87' 'ML-DSA' 'RS256' 'RSASSA-PKCS1-v1_5 SHA-256' 'PS256' 'RSASSA-PSS SHA-256' 'RS384' 'RSASSA-PKCS1-v1_5 SHA-384' 'PS384' 'RSASSA-PSS SHA-384' 'RS512' 'RSASSA-PKCS1-v1_5 SHA-512' 'PS512' 'RSASSA-PSS SHA-512' 'SLH-DSA-SHA2-128s' 'SLH-DSA (draft)' 'SLH-DSA-SHAKE-128s' 'SLH-DSA (draft)'
        case 2
            printf '%s\t%s\n' 'acme' 'RFC 8555 ACME requests'
        case 3
            printf '%s\t%s\n' 'raw' '' 'base64' '' 'base64url' '' 'hex' ''
        case 4
            printf '%s\t%s\n' 'ES256' 'ECDSA P-256' 'ES384' 'ECDSA P-384' 'ES512' 'ECDSA P-521' 'ES256K' 'ECDSA secp256k1' 'Ed25519' 'EdDSA Ed25519' 'Ed448' 'EdDSA Ed448' 'EdDSA' 'EdDSA (deprecated)' 'ed25519-nkey' 'EdDSA Ed25519 (private use)' 'HS256' 'HMAC SHA-256' 'HS384' 'HMAC SHA-384' 'HS512' 'HMAC SHA-512' 'ML-DSA-44' 'ML-DSA' 'ML-DSA-65' 'ML-DSA' 'ML-DSA-87' 'ML-DSA' 'RS256' 'RSASSA-PKCS1-v1_5 SHA-256' 'PS256' 'RSASSA-PSS SHA-256' 'RS384' 'RSASSA-PKCS1-v1_5 SHA-384' 'PS384' 'RSASSA-PSS SHA-384' 'RS512' 'RSASSA-PKCS1-v1_5 SHA-512' 'PS512' 'RSASSA-PSS SHA-512' 'SLH-DSA-SHA2-128s' 'SLH-DSA (draft)' 'SLH-DSA-SHAKE-128s' 'SLH-DSA (draft)'
        case 5
            printf '%s\t%s\n' 'ES256' 'ECDSA P-256' 'ES384' 'ECDSA P-384' 'ES512' 'ECDSA P-521' 'ES256K' 'ECDSA secp256k1' 'Ed25519' 'EdDSA Ed25519' 'Ed448' 'EdDSA Ed448' 'HS256' 'HMAC SHA-256' 'HS384' 'HMAC SHA-384' 'HS512' 'HMAC SHA-512' 'ML-DSA-44' 'ML-DSA' 'ML-DSA-65' 'ML-DSA' 'ML-DSA-87' 'ML-DSA' 'RS256' 'RSASSA-PKCS1-v1_5 SHA-256' 'PS256' 'RSASSA-PSS SHA-256' 'RS384' 'RSASSA-PKCS1-v1_5 SHA-384' 'PS384' 'RSASSA-PSS SHA-384' 'RS512' 'RSASSA-PKCS1-v1_5 SHA-512' 'PS512' 'RSASSA-PSS SHA-512' 'SLH-DSA-SHA2-128s' 'SLH-DSA (draft)' 'SLH-DSA-SHAKE-128s' 'SLH-DSA (draft)'
        case 6
            printf '%s\t%s\n' '2048' '' '3072' '' '4096' ''
        case 7
            printf '%s\t%s\n' 'jwk' 'JSON Web Key' 'pem' 'PEM: PKCS #8 or SPKI'
        case 8
            printf '%s\t%s\n' 'Ed25519' 'ed25519' 'ML-DSA-44' 'ml-dsa-44' 'ML-DSA-65' 'ml-dsa-65' 'ML-DSA-87' 'ml-dsa-87' 'X25519' 'x25519' 'X-Wing+ML-DSA-44' 'xwing-ml-dsa-44'
        case 9
            printf '%s\t%s\n' 'account' 'account key' 'cluster' 'cluster key' 'curve' 'curve (encryption) key' 'operator' 'operator key' 'server' 'server key' 'user' 'user key'
        case 10
            printf '%s\t%s\n' 'account' 'account key' 'cluster' 'cluster key' 'operator' 'operator key' 'server' 'server key' 'user' 'user key'
        case 11
            printf '%s\t%s\n' 'hex' '' 'base64' '' 'base64url' ''
        case 12
            printf '%s\t%s\n' 'sha256' 'SHA-256' 'sha384' 'SHA-384' 'sha512' 'SHA-512' 'sha1' 'SHA-1: weak, for legacy webhooks'
        case 13
            printf '%s\t%s\n' 'zsh' 'native zsh completion (_arguments)' 'bash' 'bash 4.2 or later' 'fish' 'fish 3 or later'
        case 14
            printf '%s\t%s\n' 'cyclonedx' 'CycloneDX 1.6 JSON' 'spdx' 'SPDX 2.3 JSON'
    end
end

# The kinds of value.  Each __jwt_type_TAG prints the words that
# complete WORD (its first argument), each after PREFIX (its second).
functions -q __jwt_type_acme_tokens
or function __jwt_type_acme_tokens
    # ACME challenge token: nothing to offer.
    return 0
end

functions -q __jwt_type_algorithms
or function __jwt_type_algorithms
    __jwt_choose $argv
end

functions -q __jwt_type_audiences
or function __jwt_type_audiences
    # audience (aud): nothing to offer.
    return 0
end

functions -q __jwt_type_bits
or function __jwt_type_bits
    __jwt_choose $argv
end

functions -q __jwt_type_ca_files
or function __jwt_type_ca_files
    __jwt_files $argv 'PEM certificates to trust'
end

functions -q __jwt_type_cert_files
or function __jwt_type_cert_files
    __jwt_files $argv 'certificate file (PEM or DER, a JWK or JWK Set with x5c, or a token)'
end

functions -q __jwt_type_claims
or function __jwt_type_claims
    # claim name: nothing to offer.
    return 0
end

functions -q __jwt_type_durations
or function __jwt_type_durations
    # duration such as 30s, 5m or 1h: nothing to offer.
    return 0
end

functions -q __jwt_type_encodings
or function __jwt_type_encodings
    __jwt_choose $argv
end

functions -q __jwt_type_env_vars
or function __jwt_type_env_vars
    for v in (set --names --export)
        printf '%s%s\t%s\n' $argv[2] $v 'environment variable'
    end
end

functions -q __jwt_type_files
or function __jwt_type_files
    __jwt_files $argv 'file'
end

functions -q __jwt_type_formats
or function __jwt_type_formats
    __jwt_choose $argv
end

functions -q __jwt_type_hashes
or function __jwt_type_hashes
    __jwt_choose $argv
end

functions -q __jwt_type_help_topics
or function __jwt_type_help_topics
    if test $__jwt_nops -eq 0
        __jwt_commands
        __jwt_topics
    else
        __jwt_subs (__jwt_canon $__jwt_prev)
    end
end

functions -q __jwt_type_issuer_urls
or function __jwt_type_issuer_urls
    __jwt_url $argv
end

functions -q __jwt_type_issuers
or function __jwt_type_issuers
    # issuer (iss): nothing to offer.
    return 0
end

functions -q __jwt_type_json_files
or function __jwt_type_json_files
    __jwt_files $argv 'JSON file'
end

functions -q __jwt_type_jwks_sources
or function __jwt_type_jwks_sources
    string match -q -- '*:*' $argv[1]
    or __jwt_files $argv 'JWK Set file'
    __jwt_url $argv
end

functions -q __jwt_type_jwt_ids
or function __jwt_type_jwt_ids
    # JWT ID (jti): nothing to offer.
    return 0
end

functions -q __jwt_type_key_files
or function __jwt_type_key_files
    __jwt_files $argv 'key file (JWK, JWK Set, PEM or DER)'
end

functions -q __jwt_type_kids
or function __jwt_type_kids
    # key ID (kid): nothing to offer.
    return 0
end

functions -q __jwt_type_labels
or function __jwt_type_labels
    # PEM label such as CERTIFICATE: nothing to offer.
    return 0
end

functions -q __jwt_type_names
or function __jwt_type_names
    # name: DNS name, IP address, URI or email address: nothing to offer.
    return 0
end

functions -q __jwt_type_nkey_files
or function __jwt_type_nkey_files
    __jwt_files $argv 'file of nkeys or seeds'
end

functions -q __jwt_type_nkeys
or function __jwt_type_nkeys
    __jwt_files $argv 'file of public nkeys'
end

functions -q __jwt_type_numbers
or function __jwt_type_numbers
    # number: nothing to offer.
    return 0
end

functions -q __jwt_type_output_files
or function __jwt_type_output_files
    __jwt_files $argv 'new file to write (created 0600; never overwritten)'
end

functions -q __jwt_type_pointers
or function __jwt_type_pointers
    # JSON Pointer such as /nats/expires ('*' matches any member): nothing to offer.
    return 0
end

functions -q __jwt_type_profiles
or function __jwt_type_profiles
    __jwt_choose $argv
end

functions -q __jwt_type_roles
or function __jwt_type_roles
    __jwt_choose $argv
end

functions -q __jwt_type_secret_files
or function __jwt_type_secret_files
    __jwt_files $argv 'file holding a secret'
end

functions -q __jwt_type_shells
or function __jwt_type_shells
    __jwt_choose $argv
end

functions -q __jwt_type_signatures
or function __jwt_type_signatures
    # signature: hex or base64, or the service's header: nothing to offer.
    return 0
end

functions -q __jwt_type_subjects
or function __jwt_type_subjects
    # subject (sub): nothing to offer.
    return 0
end

functions -q __jwt_type_time_zones
or function __jwt_type_time_zones
    printf '%s%s\t%s\n' $argv[2] UTC 'Coordinated Universal Time' $argv[2] local 'the local time zone'
    set -l base /usr/share/zoneinfo
    test -d $base; or return
    for z in $base/$argv[1]*
        set -l name (string replace -- $base/ '' $z)
        string match -qr -- '^[A-Z]' $name; or continue
        if test -d $z
            printf '%s%s/\n' $argv[2] $name
        else
            printf '%s%s\t%s\n' $argv[2] $name time\ zone
        end
    end
end

functions -q __jwt_type_times
or function __jwt_type_times
    # time: RFC 3339, epoch seconds, or a duration from now such as -2h: nothing to offer.
    return 0
end

functions -q __jwt_type_timestamps
or function __jwt_type_timestamps
    # timestamp: epoch seconds, or now: nothing to offer.
    return 0
end

functions -q __jwt_type_token_files
or function __jwt_type_token_files
    __jwt_files $argv 'file holding tokens'
end

functions -q __jwt_type_token_urls
or function __jwt_type_token_urls
    __jwt_url $argv
end

functions -q __jwt_type_tokens
or function __jwt_type_tokens
    switch $__jwt_mode
        case files
            __jwt_type_token_files $argv
        case urls
            __jwt_type_token_urls $argv
        case '*'
            if string match -q -- '@*' $argv[1]
                __jwt_type_token_files (string sub -s 2 -- $argv[1]) $argv[2]@
            else if test -z "$argv[1]"
                printf '%s\t%s\n' @ '@FILE, a file of tokens'
            end
    end
end

functions -q __jwt_type_types
or function __jwt_type_types
    # typ value such as JWT or at+jwt: nothing to offer.
    return 0
end

functions -q __jwt_type_urls
or function __jwt_type_urls
    __jwt_url $argv
end

# __jwt_opt SHORT LONG VALUE REPEAT DESCRIPTION: an option of the command.
function __jwt_opt
    set -l short $argv[1]
    set -l long $argv[2]
    if test -n "$short"
        set -a __jwt_names $short
        set -a __jwt_other $long
        set -a __jwt_vals $argv[3]
        set -a __jwt_rep $argv[4]
        set -a __jwt_descs $argv[5]
    end
    set -a __jwt_names $long
    set -a __jwt_other $short
    set -a __jwt_vals $argv[3]
    set -a __jwt_rep $argv[4]
    set -a __jwt_descs $argv[5]
end

# __jwt_val NAME: the value spec of option NAME; false if it takes none.
function __jwt_val
    set -l i (contains -i -- $argv[1] $__jwt_names)
    or return 1
    test -n "$__jwt_vals[$i]"
    and echo $__jwt_vals[$i]
end

# __jwt_files WORD PREFIX DESCRIPTION: files and directories matching WORD.
function __jwt_files
    for f in (complete -C"'' $argv[1]")
        printf '%s%s\t%s\n' $argv[2] $f $argv[3]
    end
end

# __jwt_url WORD PREFIX: the scheme of a URL (fish keeps no URL database).
function __jwt_url
    printf '%s%s\t%s\n' $argv[2] https:// 'URL prefix'
    contains -- --insecure-http $__jwt_seen
    and printf '%s%s\t%s\n' $argv[2] http:// 'URL prefix (insecure)'
end

# __jwt_choose WORD PREFIX LIST [SEPARATOR]: one value of a list, or several
# joined by SEPARATOR.
function __jwt_choose
    set -l head
    if set -q argv[4]
        set -l parts (string split -r -m1 -- $argv[4] $argv[1])
        set -q parts[2]
        and set head $parts[1]$argv[4]
    end
    for l in (__jwt_list $argv[3])
        printf '%s%s%s\n' $argv[2] $head $l
    end
end

# __jwt_value SPEC WORD PREFIX: complete WORD, a value of kind SPEC.
function __jwt_value
    set -l spec (string split ' ' -- $argv[1])
    set -l fn __jwt_type_(string replace -a -- - _ $spec[1])
    $fn $argv[2] $argv[3] $spec[2..-1]
end

function __jwt_complete
    set -l words (commandline -xpc 2>/dev/null; or commandline -opc)
    set -l cur (commandline -ct)
    set -q cur[1]
    or set cur ''

    set -l n (count $words)
    set -g __jwt_seen
    set -g __jwt_mode
    set -g __jwt_nops 0
    set -g __jwt_prev $words[-1]
    if test $n -eq 1
        if string match -q -- '-*' $cur
            printf '%s\t%s\n' -h 'show the commands' --help 'show the commands'
        else
            __jwt_commands
        end
        return
    end
    set -l path (__jwt_canon $words[2])
    set -l i 3
    if __jwt_subs $path >/dev/null
        if test $n -eq 2
            __jwt_subs $path
            return
        end
        set path "$path $words[3]"
        set i 4
    end
    if test "$path" = help
        set __jwt_nops (math $n - 2)
        test $__jwt_nops -lt 2
        and __jwt_type_help_topics "$cur" ''
        return
    end
    __jwt_spec $path
    or return

    # Follow the parser over the words before the cursor.
    set -l expect
    set -l endopts 0
    while test $i -le $n
        set -l w $words[$i]
        set i (math $i + 1)
        if test -n "$expect"
            set expect
            continue
        end
        if test $endopts = 1; or not string match -qr -- '^-.' $w; or string match -qr -- '^-[0-9]' $w
            set __jwt_nops (math $__jwt_nops + 1)
            continue
        end
        if test "$w" = --
            set endopts 1
            continue
        end
        if string match -q -- '--*' $w
            set -l name (string split -m1 -- = $w)[1]
            set -a __jwt_seen $name
            switch $name
                case --files --creds
                    set __jwt_mode files
                case --urls
                    set __jwt_mode urls
            end
            if not string match -q -- '*=*' $w; and __jwt_val $name >/dev/null
                set expect $name
            end
            continue
        end
        set -l len (string length -- $w)
        for j in (seq 2 $len)
            set -l c -(string sub -s $j -l 1 -- $w)
            set -a __jwt_seen $c
            switch $c
                case -f
                    set __jwt_mode files
                case -u
                    set __jwt_mode urls
            end
            if __jwt_val $c >/dev/null
                test $j -eq $len
                and set expect $c
                break
            end
        end
    end

    if test -n "$expect"
        __jwt_value (__jwt_val $expect) "$cur" ''
        return
    end
    if test $endopts = 0; and string match -q -- '--*=*' $cur
        set -l name (string split -m1 -- = $cur)
        set -l spec (__jwt_val $name[1])
        and __jwt_value $spec $name[2] $name[1]=
        return
    end
    if test $endopts = 0; and string match -qr -- '^-' $cur; and not string match -qr -- '^-[0-9]' $cur
        if not string match -q -- '--*' $cur
            # Stacked short options: complete the value of the first that takes one.
            set -l len (string length -- $cur)
            if test $len -ge 2
                for j in (seq 2 $len)
                    set -l c -(string sub -s $j -l 1 -- $cur)
                    if set -l spec (__jwt_val $c)
                        test $j -lt $len
                        and __jwt_value $spec (string sub -s (math $j + 1) -- $cur) (string sub -l $j -- $cur)
                        return
                    end
                end
            end
        end
        for k in (seq (count $__jwt_names))
            if test $__jwt_rep[$k] = 0
                contains -- $__jwt_names[$k] $__jwt_seen
                and continue
                test -n "$__jwt_other[$k]"; and contains -- $__jwt_other[$k] $__jwt_seen
                and continue
            end
            printf '%s\t%s\n' $__jwt_names[$k] $__jwt_descs[$k]
        end
        test "$cur" = -; and test $__jwt_op[3] = 1
        and printf '%s\t%s\n' - 'standard input'
        return
    end
    test $__jwt_op[2] -ge 0; and test $__jwt_nops -ge $__jwt_op[2]
    and return

    # An operand.
    set -l kind $__jwt_op[1]
    if test $__jwt_op[3] = 1; and contains -- "$cur" '' -
        printf '%s\t%s\n' - 'standard input'
    end
    switch $kind
        case none
            return
        case '*'
            set -l list
            test $__jwt_op[4] != 0
            and set list $__jwt_op[4]
            set -l fn __jwt_type_(string replace -a -- - _ $kind)
            $fn "$cur" '' $list
    end
end

complete -c jwt -e
complete -c jwt -f -a '(__jwt_complete)'
