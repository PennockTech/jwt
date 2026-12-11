package cli

import (
	"fmt"
	"strings"
)

// bashScript writes the bash completion: the data generated per command,
// and a small engine that follows the parser's rules (getopt.go).
func bashScript(specs []*cmdSpec) string {
	g := &bashGen{lists: map[string]int{}}
	var data strings.Builder
	data.WriteString("_jwt_spec() {\n  case $1 in\n")
	var walk func(*cmdSpec)
	walk = func(s *cmdSpec) {
		if len(s.subs) > 0 {
			for _, sub := range s.subs {
				walk(sub)
			}
			return
		}
		g.command(&data, s)
	}
	for _, s := range specs {
		walk(s)
	}
	data.WriteString("    *) return 1 ;;\n  esac\n}\n\n")

	var b strings.Builder
	b.WriteString(`# bash completion for jwt ` + version() + `, written by 'jwt completion bash'.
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

`)
	// Commands, aliases, groups.
	var cmds, aliasCases, groupCases []string
	for _, s := range specs {
		cmds = append(cmds, s.name)
		cmds = append(cmds, s.aliases...)
		for _, a := range s.aliases {
			aliasCases = append(aliasCases, fmt.Sprintf("    %s) REPLY=%s ;;", a, s.name))
		}
		if len(s.subs) > 0 {
			var subs []string
			for _, sub := range s.subs {
				subs = append(subs, sub.name)
			}
			groupCases = append(groupCases, fmt.Sprintf("    %s) REPLY=%q ;;", s.name, strings.Join(subs, " ")))
		}
	}
	var topics []string
	for _, t := range helpTopics() {
		topics = append(topics, t.name)
	}
	fmt.Fprintf(&b, "_jwt_commands=%q\n_jwt_topics=%q\n\n", strings.Join(cmds, " "), strings.Join(topics, " "))
	fmt.Fprintf(&b, "# _jwt_canon NAME: the command an alias names, in REPLY.\n_jwt_canon() {\n  REPLY=$1\n  case $1 in\n%s\n  esac\n}\n\n", strings.Join(aliasCases, "\n"))
	fmt.Fprintf(&b, "# _jwt_group NAME: the sub-commands of a command that has them, in REPLY.\n_jwt_group() {\n  REPLY=\n  case $1 in\n%s\n    *) return 1 ;;\n  esac\n}\n\n", strings.Join(groupCases, "\n"))

	b.WriteString(data.String())

	b.WriteString("# _jwt_list N: the values of list N, in _jwt_r.\n_jwt_list() {\n  case $1 in\n")
	for i, l := range g.order {
		fmt.Fprintf(&b, "    %d) _jwt_r=(%s) ;;\n", i+1, l)
	}
	b.WriteString("  esac\n}\n\n")
	b.WriteString(bashEngine)
	return b.String()
}

type bashGen struct {
	lists map[string]int
	order []string
}

func (g *bashGen) list(cs []choice) int {
	var vals []string
	for _, c := range cs {
		vals = append(vals, bsq(c.value))
	}
	text := strings.Join(vals, " ")
	if n, ok := g.lists[text]; ok {
		return n
	}
	g.order = append(g.order, text)
	g.lists[text] = len(g.order)
	return len(g.order)
}

// valueSpec is "kind [list [sep]]".
func (g *bashGen) valueSpec(tag string, cs []choice, sep string) string {
	if kinds[tag].act != actChoices {
		return tag
	}
	v := fmt.Sprintf("%s %d", tag, g.list(cs))
	if sep != "" {
		v += " " + sep
	}
	return v
}

func (g *bashGen) command(b *strings.Builder, s *cmdSpec) {
	opts := []string{"-h", "--help"}
	var vals, reps, aliases []string
	for _, o := range s.opts {
		long := "--" + o.long
		names := []string{long}
		if o.short != 0 {
			short := "-" + string(o.short)
			names = append(names, short)
			aliases = append(aliases, fmt.Sprintf("[%s]=%s [%s]=%s", short, long, long, short))
		}
		opts = append(opts, long)
		for _, n := range names {
			if o.value {
				vals = append(vals, fmt.Sprintf("[%s]=%s", n, bsq(g.valueSpec(o.kind, o.choices, o.sep))))
			}
			if o.repeat {
				reps = append(reps, fmt.Sprintf("[%s]=1", n))
			}
		}
	}
	names := []string{s.path}
	if !strings.Contains(s.path, " ") {
		names = append(names, describeAliases(s.name)...)
	}
	for i, n := range names {
		names[i] = bsq(n)
	}
	op := s.operand
	opKind, opList := op.kind, "0"
	if opKind == "" {
		opKind = "none"
	}
	if len(op.choices) > 0 {
		opList = fmt.Sprint(g.list(op.choices))
	}
	stdin := 0
	if op.stdin {
		stdin = 1
	}
	fmt.Fprintf(b, "    %s)\n      _jwt_opts=(%s)\n      _jwt_val=(%s)\n      _jwt_rep=(%s)\n      _jwt_alias=(%s)\n      _jwt_op=(%s %d %d %s) ;;\n",
		strings.Join(names, "|"), strings.Join(opts, " "), strings.Join(vals, " "), strings.Join(reps, " "), strings.Join(aliases, " "),
		opKind, op.max, stdin, opList)
}

// describeAliases returns the aliases of a top-level command.
func describeAliases(name string) []string {
	if c, ok := findCommand(name); ok {
		return c.aliases
	}
	return nil
}

// bsq quotes s for bash, in single quotes when it needs quoting.
func bsq(s string) string {
	if validName(s) && !strings.ContainsAny(s, "#") {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// bashEngine completes from the data above.  It reads the words itself
// from COMP_WORDS, joining words that bash split at characters in
// COMP_WORDBREAKS (as in --key=FILE), and replies relative to the part of
// the word that readline replaces.
const bashEngine = `# _jwt_words: the words up to the cursor in words, rejoined where bash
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
`
