# bash completion for jwt (devel), written by 'jwt completion bash'.
#
# Install as ~/.local/share/bash-completion/completions/jwt, or load it
# into a running shell with: source <(jwt completion bash)
#
# It needs bash 4.2 or later; older bash gets file name completion only.
# Nothing here runs jwt: everything is generated into this file.

if (( BASH_VERSINFO[0] < 4 || (BASH_VERSINFO[0] == 4 && BASH_VERSINFO[1] < 2) )); then
  complete -o default -o bashdefault jwt
  return 0 2>/dev/null || exit 0
fi

_jwt_commands="decode show verify diff extract sign keygen jwk jwks nkey hmac acme cert time base64url b64u completion version help"
_jwt_topics="topics algorithms exit-codes input secrets skill"

# _jwt_canon NAME: the command an alias names, in REPLY.
_jwt_canon() {
  REPLY=$1
  case $1 in
    show) REPLY=decode ;;
    b64u) REPLY=base64url ;;
  esac
}

# _jwt_group NAME: the sub-commands of a command that has them, in REPLY.
_jwt_group() {
  REPLY=
  case $1 in
    jwk) REPLY="convert public thumbprint" ;;
    jwks) REPLY="show" ;;
    nkey) REPLY="export gen import inspect public" ;;
    acme) REPLY="keyauth" ;;
    cert) REPLY="show" ;;
    *) return 1 ;;
  esac
}

_jwt_spec() {
  case $1 in
    decode|show)
      _jwt_opts=(-h --help --at --creds --env --envelope --extract --files --insecure-http --json --jsonc --nats --no-header --payload-only --raw --time-field --tz --urls --verbose)
      _jwt_val=([--at]=times [--env]=env-vars [--time-field]=pointers [--tz]=time-zones)
      _jwt_rep=([--time-field]=1)
      _jwt_alias=([-x]=--extract [--extract]=-x [-f]=--files [--files]=-f [-c]=--jsonc [--jsonc]=-c [-H]=--no-header [--no-header]=-H [-u]=--urls [--urls]=-u [-v]=--verbose [--verbose]=-v)
      _jwt_op=(tokens -1 1 0) ;;
    verify)
      _jwt_opts=(-h --help --alg --allow-empty-secret --allow-none --allow-private-hosts --allow-weak-crypto --at --aud --ca --ca-name --creds --dangerous-public-key-secret --diagnose --eab-key --env --envelope --extract --files --ignore-exp --ignore-unknown-crit --insecure-http --iss --issuer --issuer-from-token --issuer-nkey --issuer-nkey-seed --json --jsonc --jti --jwks --key --kid --leeway --nats --no-cache --no-draft-algs --no-header --payload --payload-only --profile --quiet --raw --require --secret-encoding --secret-env --secret-file --sub --time-field --typ --tz --urls --verbose)
      _jwt_val=([--alg]='algorithms 1 ,' [--at]=times [--aud]=audiences [--ca]=ca-files [--ca-name]=names [--eab-key]=secret-files [--env]=env-vars [--iss]=issuers [--issuer]=issuer-urls [--issuer-nkey]=nkeys [--issuer-nkey-seed]=secret-files [--jti]=jwt-ids [--jwks]=jwks-sources [--key]=key-files [-k]=key-files [--kid]=kids [--leeway]=durations [--payload]=files [--profile]='profiles 2' [--require]=claims [--secret-encoding]='encodings 3' [--secret-env]=env-vars [--secret-file]=secret-files [--sub]=subjects [--time-field]=pointers [--typ]=types [--tz]=time-zones)
      _jwt_rep=([--alg]=1 [--aud]=1 [--ca]=1 [--ca-name]=1 [--issuer-nkey]=1 [--issuer-nkey-seed]=1 [--jwks]=1 [--key]=1 [-k]=1 [--require]=1 [--time-field]=1)
      _jwt_alias=([-x]=--extract [--extract]=-x [-f]=--files [--files]=-f [-c]=--jsonc [--jsonc]=-c [-k]=--key [--key]=-k [-H]=--no-header [--no-header]=-H [-q]=--quiet [--quiet]=-q [-u]=--urls [--urls]=-u [-v]=--verbose [--verbose]=-v)
      _jwt_op=(tokens -1 1 0) ;;
    diff)
      _jwt_opts=(-h --help --creds --env --extract --files --insecure-http --jq-paths --json --nats --quiet --time-field --tz --urls --verbose)
      _jwt_val=([--env]=env-vars [--time-field]=pointers [--tz]=time-zones)
      _jwt_rep=([--time-field]=1)
      _jwt_alias=([-x]=--extract [--extract]=-x [-f]=--files [--files]=-f [-j]=--json [--json]=-j [-q]=--quiet [--quiet]=-q [-u]=--urls [--urls]=-u [-v]=--verbose [--verbose]=-v)
      _jwt_op=(tokens 2 1 0) ;;
    extract)
      _jwt_opts=(-h --help --json)
      _jwt_val=()
      _jwt_rep=()
      _jwt_alias=([-j]=--json [--json]=-j)
      _jwt_op=(files -1 1 0) ;;
    sign)
      _jwt_opts=(-h --help --alg --allow-empty-secret --allow-weak-crypto --any-payload --compact --dangerous-embed-private --dangerous-public-key-secret --deterministic --exp --header-file --iat --key --kid --nbf --no-kid --no-typ --secret-encoding --secret-env --secret-file --typ)
      _jwt_val=([--alg]='algorithms 4' [--exp]=times [--header-file]=json-files [--key]=key-files [-k]=key-files [--kid]=kids [--nbf]=times [--secret-encoding]='encodings 3' [--secret-env]=env-vars [--secret-file]=secret-files [--typ]=types)
      _jwt_rep=([--key]=1 [-k]=1)
      _jwt_alias=([-k]=--key [--key]=-k)
      _jwt_op=(json-files 1 1 0) ;;
    keygen)
      _jwt_opts=(-h --help --alg --allow-weak-crypto --bits --format --kid --out --public-out)
      _jwt_val=([--alg]='algorithms 5' [--bits]='bits 6' [--format]='formats 7' [--kid]=kids [--out]=output-files [--public-out]=output-files)
      _jwt_rep=()
      _jwt_alias=()
      _jwt_op=(none 0 0 0) ;;
    'jwk convert')
      _jwt_opts=(-h --help --format --out --private)
      _jwt_val=([--format]='formats 7' [--out]=output-files)
      _jwt_rep=()
      _jwt_alias=()
      _jwt_op=(key-files 1 1 0) ;;
    'jwk public')
      _jwt_opts=(-h --help --format --out)
      _jwt_val=([--format]='formats 7' [--out]=output-files)
      _jwt_rep=()
      _jwt_alias=()
      _jwt_op=(key-files 1 1 0) ;;
    'jwk thumbprint')
      _jwt_opts=(-h --help)
      _jwt_val=()
      _jwt_rep=()
      _jwt_alias=()
      _jwt_op=(key-files 1 1 0) ;;
    'jwks show')
      _jwt_opts=(-h --help --insecure-http --issuer --json --jsonc --no-cache --show-private --verbose)
      _jwt_val=([--issuer]=issuer-urls)
      _jwt_rep=()
      _jwt_alias=([-c]=--jsonc [--jsonc]=-c [-v]=--verbose [--verbose]=-v)
      _jwt_op=(jwks-sources 1 1 0) ;;
    'nkey export')
      _jwt_opts=(-h --help --format --kid --out --private)
      _jwt_val=([--format]='formats 7' [--kid]=kids [--out]=output-files)
      _jwt_rep=()
      _jwt_alias=()
      _jwt_op=(nkey-files 1 1 0) ;;
    'nkey gen')
      _jwt_opts=(-h --help --alg --out --public-out)
      _jwt_val=([--alg]='algorithms 8' [--out]=output-files [--public-out]=output-files)
      _jwt_rep=()
      _jwt_alias=()
      _jwt_op=(roles 1 0 9) ;;
    'nkey import')
      _jwt_opts=(-h --help --out --private --role)
      _jwt_val=([--out]=output-files [--role]='roles 10')
      _jwt_rep=()
      _jwt_alias=()
      _jwt_op=(key-files 1 1 0) ;;
    'nkey inspect')
      _jwt_opts=(-h --help)
      _jwt_val=()
      _jwt_rep=()
      _jwt_alias=()
      _jwt_op=(nkeys 1 1 0) ;;
    'nkey public')
      _jwt_opts=(-h --help --id)
      _jwt_val=()
      _jwt_rep=()
      _jwt_alias=()
      _jwt_op=(nkeys 1 1 0) ;;
    hmac)
      _jwt_opts=(-h --help --allow-empty-secret --diagnose --expect --format --github --hash --quiet --secret-encoding --secret-env --secret-file --slack --stripe --timestamp --tolerance)
      _jwt_val=([--expect]=signatures [--format]='formats 11' [--hash]='hashes 12' [--secret-encoding]='encodings 3' [--secret-env]=env-vars [--secret-file]=secret-files [--timestamp]=timestamps [--tolerance]=durations)
      _jwt_rep=()
      _jwt_alias=([-q]=--quiet [--quiet]=-q)
      _jwt_op=(files 1 1 0) ;;
    'acme keyauth')
      _jwt_opts=(-h --help --json --jsonc --token)
      _jwt_val=([--token]=acme-tokens)
      _jwt_rep=()
      _jwt_alias=([-c]=--jsonc [--jsonc]=-c)
      _jwt_op=(key-files 1 1 0) ;;
    'cert show')
      _jwt_opts=(-h --help --json --jsonc --pem --tz)
      _jwt_val=([--tz]=time-zones)
      _jwt_rep=()
      _jwt_alias=([-c]=--jsonc [--jsonc]=-c)
      _jwt_op=(cert-files -1 1 0) ;;
    time)
      _jwt_opts=(-h --help --epoch --ms --rfc3339 --tz)
      _jwt_val=([--tz]=time-zones)
      _jwt_rep=()
      _jwt_alias=([-e]=--epoch [--epoch]=-e [-r]=--rfc3339 [--rfc3339]=-r)
      _jwt_op=(times -1 0 0) ;;
    base64url|b64u)
      _jwt_opts=(-h --help --decode --pad --pem --std --strict --wrap)
      _jwt_val=([--pem]=labels [--wrap]=numbers)
      _jwt_rep=()
      _jwt_alias=([-d]=--decode [--decode]=-d)
      _jwt_op=(files 1 1 0) ;;
    completion)
      _jwt_opts=(-h --help)
      _jwt_val=()
      _jwt_rep=()
      _jwt_alias=()
      _jwt_op=(shells 1 0 13) ;;
    version)
      _jwt_opts=(-h --help --json --sbom)
      _jwt_val=([--sbom]='formats 14')
      _jwt_rep=()
      _jwt_alias=([-j]=--json [--json]=-j)
      _jwt_op=(none 0 0 0) ;;
    help)
      _jwt_opts=(-h --help)
      _jwt_val=()
      _jwt_rep=()
      _jwt_alias=()
      _jwt_op=(help-topics 2 0 0) ;;
    *) return 1 ;;
  esac
}

# _jwt_list N: the values of list N, in _jwt_r.
_jwt_list() {
  case $1 in
    1) _jwt_r=(none ES256 ES384 ES512 ES256K Ed25519 Ed448 EdDSA ed25519-nkey ed25519 HS256 HS384 HS512 ML-DSA-44 ML-DSA-65 ML-DSA-87 RS256 PS256 RS384 PS384 RS512 PS512 SLH-DSA-SHA2-128s SLH-DSA-SHAKE-128s) ;;
    2) _jwt_r=(acme) ;;
    3) _jwt_r=(raw base64 base64url hex) ;;
    4) _jwt_r=(ES256 ES384 ES512 ES256K Ed25519 Ed448 EdDSA ed25519-nkey HS256 HS384 HS512 ML-DSA-44 ML-DSA-65 ML-DSA-87 RS256 PS256 RS384 PS384 RS512 PS512 SLH-DSA-SHA2-128s SLH-DSA-SHAKE-128s) ;;
    5) _jwt_r=(ES256 ES384 ES512 ES256K Ed25519 Ed448 HS256 HS384 HS512 ML-DSA-44 ML-DSA-65 ML-DSA-87 RS256 PS256 RS384 PS384 RS512 PS512 SLH-DSA-SHA2-128s SLH-DSA-SHAKE-128s) ;;
    6) _jwt_r=(2048 3072 4096) ;;
    7) _jwt_r=(jwk pem) ;;
    8) _jwt_r=(Ed25519 ML-DSA-44 ML-DSA-65 ML-DSA-87 X25519 X-Wing+ML-DSA-44) ;;
    9) _jwt_r=(account cluster curve operator server user) ;;
    10) _jwt_r=(account cluster operator server user) ;;
    11) _jwt_r=(hex base64 base64url) ;;
    12) _jwt_r=(sha256 sha384 sha512 sha1) ;;
    13) _jwt_r=(zsh bash fish) ;;
    14) _jwt_r=(cyclonedx spdx) ;;
  esac
}

# _jwt_words: the words up to the cursor in words, rejoined where bash
# split them at a word-break character, and the index of the last in cword.
_jwt_words() {
  local line=${COMP_LINE:0:COMP_POINT} pos=0 i w rest trimmed gap
  words=()
  for (( i = 0; i <= COMP_CWORD; i++ )); do
    rest=${line:pos}
    trimmed=${rest#"${rest%%[![:space:]]*}"}
    gap=$(( ${#rest} - ${#trimmed} ))
    w=${COMP_WORDS[i]}
    (( i == COMP_CWORD )) && w=$trimmed
    if (( i > 0 && gap == 0 )); then
      words[${#words[@]}-1]+=$w
    else
      words+=("$w")
    fi
    pos=$(( pos + gap + ${#w} ))
  done
  cword=$(( ${#words[@]} - 1 ))
}

# _jwt_reply CANDIDATE...: offer the candidates, which complete the whole
# logical word, as completions of the part readline replaces.
_jwt_reply() {
  local line=${COMP_LINE:0:COMP_POINT}
  local rlword=${line##*[$COMP_WORDBREAKS]}
  local before=${line:0:${#line}-${#rlword}}
  # @ and $ break words, but readline keeps them in the word it replaces.
  [[ $before == *[@\$] ]] && rlword=${before: -1}$rlword
  local strip=$(( ${#cur} - ${#rlword} )) c
  (( strip < 0 )) && strip=0
  for c in "$@"; do
    [[ $c == "$cur"* ]] && COMPREPLY+=("${c:strip}")
  done
}

# _jwt_files PREFIX WORD: files and directories matching WORD, each after PREFIX.
_jwt_files() {
  local prefix=$1 word=$2 f
  local -a found
  mapfile -t found < <(compgen -f -- "$word")
  if [[ -z $prefix && ${#found[@]} -gt 0 ]]; then
    compopt -o filenames 2>/dev/null
    _jwt_reply "${found[@]}"
    return
  fi
  compopt -o nospace 2>/dev/null
  local -a out=()
  for f in "${found[@]}"; do
    if [[ -d $f ]]; then out+=("$prefix$f/"); else out+=("$prefix$f"); fi
  done
  (( ${#out[@]} == 1 )) && [[ ${out[0]} != */ ]] && out[0]+=" "
  _jwt_reply "${out[@]}"
}

# _jwt_url PREFIX WORD: the scheme of a URL (bash keeps no URL database).
_jwt_url() {
  local s
  for s in https:// ${seen[--insecure-http]:+http://}; do
    if [[ $s == "$2"* ]]; then
      compopt -o nospace 2>/dev/null
      _jwt_reply "$1$s"
    fi
  done
}

# _jwt_value SPEC WORD PREFIX: complete WORD, a value of kind SPEC.
_jwt_value() {
  local -a spec=($1) _jwt_r
  local word=$2 prefix=$3 z
  case ${spec[0]} in
    jwks-sources)
      [[ $word != *:* ]] && _jwt_files "$prefix" "$word"
      _jwt_url "$prefix" "$word" ;;
    *files|nkeys) _jwt_files "$prefix" "$word" ;;
    *urls) _jwt_url "$prefix" "$word" ;;
    env-vars) _jwt_reply $(compgen -P "$prefix" -e -- "$word") ;;
    time-zones)
      local -a zones=("${prefix}UTC" "${prefix}local")
      if [[ -d /usr/share/zoneinfo ]]; then
        compopt -o nospace 2>/dev/null
        zones=("${prefix}UTC " "${prefix}local ")
        while IFS= read -r z; do
          if [[ -d /usr/share/zoneinfo/$z ]]; then zones+=("$prefix$z/"); else zones+=("$prefix$z "); fi
        done < <(cd /usr/share/zoneinfo && compgen -f -- "$word")
      fi
      _jwt_reply "${zones[@]}" ;;
    *)
      if [[ -n ${spec[1]} ]]; then
        _jwt_list "${spec[1]}"
        local sep=${spec[2]} head= v
        if [[ -n $sep && $word == *"$sep"* ]]; then
          head=${word%"$sep"*}$sep
        fi
        local -a out=()
        for v in "${_jwt_r[@]}"; do out+=("$prefix$head$v"); done
        _jwt_reply "${out[@]}"
      fi ;;
  esac
}

# _jwt_operand WORD MODE: complete an operand.
_jwt_operand() {
  local word=$1 mode=$2
  local kind=${_jwt_op[0]} stdin=${_jwt_op[2]} list=${_jwt_op[3]}
  local -a out=()
  (( stdin )) && [[ -z $word || $word == - ]] && out+=(-)
  case $kind in
    tokens)
      case $mode in
        files) _jwt_files "" "$word" ;;
        urls) _jwt_url "" "$word" ;;
        *)
          if [[ $word == @* ]]; then
            _jwt_files @ "${word#@}"
            return
          fi
          [[ -z $word ]] && out+=(@)
          (( ${#out[@]} == 1 )) && [[ ${out[0]} == @ ]] && compopt -o nospace 2>/dev/null ;;
      esac ;;
    *files|nkeys|jwks-sources)
      _jwt_reply "${out[@]}"
      out=()
      [[ $word != *:* ]] && _jwt_files "" "$word"
      [[ $kind == jwks-sources ]] && _jwt_url "" "$word" ;;
    help-topics)
      if (( nops == 0 )); then
        out+=($_jwt_commands $_jwt_topics)
      elif _jwt_group "${words[cword-1]}"; then
        out+=($REPLY)
      fi ;;
    none) return ;;
    *)
      if (( list )); then
        local -a _jwt_r
        _jwt_list "$list"
        out+=("${_jwt_r[@]}")
      fi ;;
  esac
  _jwt_reply "${out[@]}"
}

_jwt() {
  COMPREPLY=()
  local -a words _jwt_opts _jwt_op
  local -A _jwt_val _jwt_rep _jwt_alias seen
  local cword cur path start=2 i j w c name expect= mode= endopts= nops=0
  _jwt_words
  cur=${words[cword]}
  if (( cword == 1 )); then
    _jwt_reply $_jwt_commands
    return
  fi
  _jwt_canon "${words[1]}"
  path=$REPLY
  if _jwt_group "$path"; then
    if (( cword == 2 )); then
      _jwt_reply $REPLY
      return
    fi
    path+=" ${words[2]}"
    start=3
  fi
  if [[ $path == help ]]; then
    _jwt_op=(help-topics 2 0 0)
    nops=$(( cword - 2 ))
    (( nops < 2 )) && _jwt_operand "$cur"
    return
  fi
  _jwt_spec "$path" || return

  # Follow the parser over the words before the cursor.
  for (( i = start; i < cword; i++ )); do
    w=${words[i]}
    if [[ -n $expect ]]; then
      expect=
      continue
    fi
    if [[ -n $endopts || $w != -?* || $w == -[0-9]* ]]; then
      (( nops++ ))
      continue
    fi
    if [[ $w == -- ]]; then
      endopts=1
      continue
    fi
    if [[ $w == --* ]]; then
      name=${w%%=*}
      seen[$name]=1
      case $name in --files|--creds) mode=files ;; --urls) mode=urls ;; esac
      [[ $w != *=* && -n ${_jwt_val[$name]} ]] && expect=$name
      continue
    fi
    for (( j = 1; j < ${#w}; j++ )); do
      c=-${w:j:1}
      seen[$c]=1
      case $c in -f) mode=files ;; -u) mode=urls ;; esac
      if [[ -n ${_jwt_val[$c]} ]]; then
        (( j == ${#w} - 1 )) && expect=$c
        break
      fi
    done
  done

  if [[ -n $expect ]]; then
    _jwt_value "${_jwt_val[$expect]}" "$cur" ""
    return
  fi
  if [[ -z $endopts && $cur == --*=* ]]; then
    name=${cur%%=*}
    [[ -n ${_jwt_val[$name]} ]] && _jwt_value "${_jwt_val[$name]}" "${cur#*=}" "$name="
    return
  fi
  if [[ -z $endopts && $cur == -* && $cur != -[0-9]* ]]; then
    if [[ $cur != --* ]]; then
      # Stacked short options: complete the value of the first that takes one.
      for (( j = 1; j < ${#cur}; j++ )); do
        c=-${cur:j:1}
        if [[ -n ${_jwt_val[$c]} ]]; then
          (( j < ${#cur} - 1 )) && _jwt_value "${_jwt_val[$c]}" "${cur:j+1}" "${cur:0:j+1}"
          return
        fi
      done
    fi
    local -a offer=()
    for name in "${_jwt_opts[@]}"; do
      if [[ -n ${seen[$name]} || ( -n ${_jwt_alias[$name]} && -n ${seen[${_jwt_alias[$name]}]} ) ]] && [[ -z ${_jwt_rep[$name]} ]]; then
        continue
      fi
      offer+=("$name")
    done
    [[ $cur == - ]] && (( _jwt_op[2] )) && offer+=(-)
    _jwt_reply "${offer[@]}"
    return
  fi
  (( _jwt_op[1] >= 0 && nops >= _jwt_op[1] )) && return
  _jwt_operand "$cur" "$mode"
}

complete -F _jwt jwt
