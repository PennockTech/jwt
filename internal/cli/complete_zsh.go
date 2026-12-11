package cli

import (
	"fmt"
	"strings"
)

// zshScript writes the native zsh completion function, _jwt.
func zshScript(specs []*cmdSpec) string {
	g := &zshGen{lists: map[string]int{}}
	var b strings.Builder
	b.WriteString(`#compdef jwt
# zsh completion for jwt ` + version() + `, written by 'jwt completion zsh'.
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

`)
	// Hooks: one function per kind.
	for _, tag := range sortedKinds() {
		k := kinds[tag]
		fn := "_jwt_type_" + funcName(tag)
		var body string
		switch k.act {
		case actFiles:
			body = ""
			if k.url {
				body = fmt.Sprintf("if [[ $PREFIX == *:* ]]; then\n    _jwt_url %s\n    return\n  fi\n  ", tag)
			}
			body += fmt.Sprintf("local curcontext=\"${curcontext%%:*}:%s\" ret=1\n  _wanted %s expl %s _files && ret=0", tag, tag, zsq(k.what))
			if k.url {
				body += fmt.Sprintf("\n  _jwt_url %s && ret=0", tag)
			}
			if k.alt != "" {
				body += fmt.Sprintf("\n  _message -e %s %s", tag, zsq(k.alt))
			}
			body += "\n  return ret"
		case actEnv:
			body = fmt.Sprintf("local curcontext=\"${curcontext%%:*}:%s\"\n  _parameters -g '*export*'", tag)
		case actZones:
			body = fmt.Sprintf("local curcontext=\"${curcontext%%:*}:%s\" ret=1\n  local -a fixed=('UTC:Coordinated Universal Time' 'local:the local time zone')\n  _describe -t %s %s fixed && ret=0\n  _time_zone && ret=0\n  return ret", tag, tag, zsq(k.what))
		case actChoices:
			body = fmt.Sprintf("_jwt_choose %s %s \"$@\"", tag, zsq(k.what))
		case actURL:
			body = "_jwt_url " + tag
		case actText:
			body = fmt.Sprintf("_message -e %s %s", tag, zsq(k.what))
		case actTokens:
			body = `local curcontext="${curcontext%:*}:tokens"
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
  fi`
		case actHelp:
			body = `if (( CURRENT == 2 )); then
    _jwt_commands
    local -a topics=(` + g.helpTopics() + `)
    _describe -t help-topics 'help topic' topics
  else
    case $words[2] in` + g.helpSubs(specs) + `
    esac
  fi`
		}
		fmt.Fprintf(&b, "(( $+functions[%s] )) ||\n%s() {\n  %s\n}\n\n", fn, fn, body)
	}

	b.WriteString(`# _jwt_choose TAG DESCRIPTION LIST [SEPARATOR]: one value of a list, or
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

`)
	// Commands.
	b.WriteString("_jwt_commands() {\n  local -a cmds=(\n")
	for _, s := range specs {
		fmt.Fprintf(&b, "    %s\n", zsq(s.name+":"+zshDescEsc(s.summary)))
		for _, a := range s.aliases {
			fmt.Fprintf(&b, "    %s\n", zsq(a+":"+zshDescEsc("the same as "+s.name)))
		}
	}
	b.WriteString("  )\n  _describe -t commands 'jwt command' cmds\n}\n\n")

	var cmdFuncs strings.Builder
	for _, s := range specs {
		g.command(&cmdFuncs, s)
	}

	// The lists, before the functions that use them.
	b.WriteString("typeset -gA _jwt_lists\n")
	for i, l := range g.order {
		fmt.Fprintf(&b, "_jwt_lists[%d]=%s\n", i+1, zsq(l))
	}
	b.WriteString("\n")
	b.WriteString(cmdFuncs.String())

	b.WriteString(`_jwt() {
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
`)
	for _, s := range specs {
		names := append([]string{s.name}, s.aliases...)
		fmt.Fprintf(&b, "        %s) _jwt_%s && ret=0 ;;\n", strings.Join(names, "|"), funcName(s.path))
	}
	b.WriteString(`        *) _message 'no such command: see jwt help' ;;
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
`)
	return b.String()
}

type zshGen struct {
	lists map[string]int // list text -> number
	order []string
}

// list returns the number of a choice list in _jwt_lists.
func (g *zshGen) list(cs []choice) int {
	var lines []string
	for _, c := range cs {
		l := zshValEsc(c.value)
		if c.desc != "" {
			l += ":" + zshDescEsc(c.desc)
		}
		lines = append(lines, l)
	}
	text := strings.Join(lines, "\n")
	if n, ok := g.lists[text]; ok {
		return n
	}
	g.order = append(g.order, text)
	g.lists[text] = len(g.order)
	return len(g.order)
}

// action is the _arguments action for a value of kind tag.
func (g *zshGen) action(tag string, cs []choice, sep string) string {
	fn := "_jwt_type_" + funcName(tag)
	if kinds[tag].act == actChoices {
		a := fmt.Sprintf(" %s %d", fn, g.list(cs))
		if sep != "" {
			a += " " + zsq(sep)
		}
		return a
	}
	return " " + fn
}

func (g *zshGen) command(b *strings.Builder, s *cmdSpec) {
	fn := "_jwt_" + funcName(s.path)
	for _, sub := range s.subs {
		g.command(b, sub)
	}
	help := []string{"'(- *)-h[show usage]'", "'(- *)--help[show usage]'"}
	if len(s.subs) > 0 {
		fmt.Fprintf(b, "%s() {\n  local curcontext=\"$curcontext\" state line ret=1\n  typeset -A opt_args\n  local -a subs=(\n", fn)
		for _, sub := range s.subs {
			fmt.Fprintf(b, "    %s\n", zsq(sub.name+":"+zshDescEsc(subSummaries[sub.path])))
		}
		fmt.Fprintf(b, "  )\n  _arguments -C %s %s \\\n    '1: :{_describe -t commands \"%s sub-command\" subs}' \\\n    '*:: :->args' && ret=0\n", help[0], help[1], s.path)
		fmt.Fprintf(b, "  case $state in\n    args)\n      curcontext=\"${curcontext%%:*:*}:jwt-%s-$words[1]:\"\n      case $words[1] in\n", s.name)
		for _, sub := range s.subs {
			fmt.Fprintf(b, "        %s) _jwt_%s && ret=0 ;;\n", sub.name, funcName(sub.path))
		}
		b.WriteString("      esac\n      ;;\n  esac\n  return ret\n}\n\n")
		return
	}
	var args []string
	args = append(args, help...)
	for _, o := range s.opts {
		names := []string{"--" + o.long}
		if o.short != 0 {
			names = append([]string{"-" + string(o.short)}, names...)
		}
		prefix := "(" + strings.Join(names, " ") + ")"
		if o.repeat {
			prefix = "*"
		}
		val := ""
		if o.value {
			val = ":" + zshDescEsc(kinds[o.kind].what) + ":" + g.action(o.kind, o.choices, o.sep)
		}
		for _, n := range names {
			form := n
			if o.value {
				if strings.HasPrefix(n, "--") {
					form += "="
				} else {
					form += "+"
				}
			}
			args = append(args, zsq(prefix+form+"["+zshOptDescEsc(o.desc)+"]"+val))
		}
	}
	if op := s.operand; op.kind != "" {
		act := g.action(op.kind, op.choices, "")
		if op.stdin {
			act = " _jwt_stdin_or" + act
		}
		msg := zshDescEsc(kinds[op.kind].what)
		if op.max < 0 {
			args = append(args, zsq("*:"+msg+":"+act))
		} else {
			for i := 1; i <= op.max; i++ {
				args = append(args, zsq(fmt.Sprintf("%d:%s:%s", i, msg, act)))
			}
		}
	}
	fmt.Fprintf(b, "%s() {\n  _arguments -s -S \\\n    %s\n}\n\n", fn, strings.Join(args, " \\\n    "))
}

func (g *zshGen) helpTopics() string {
	var parts []string
	for _, t := range helpTopics() {
		parts = append(parts, zsq(t.name+":"+zshDescEsc(t.summary)))
	}
	return strings.Join(parts, " ")
}

func (g *zshGen) helpSubs(specs []*cmdSpec) string {
	var b strings.Builder
	for _, s := range specs {
		if len(s.subs) == 0 {
			continue
		}
		var subs []string
		for _, sub := range s.subs {
			subs = append(subs, zsq(sub.name+":"+zshDescEsc(subSummaries[sub.path])))
		}
		fmt.Fprintf(&b, "\n      %s) local -a subs=(%s); _describe -t commands %s subs ;;", s.name, strings.Join(subs, " "), zsq(s.name+" sub-command"))
	}
	return b.String()
}

// zsq quotes s for the shell, in single quotes.
func zsq(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// zshDescEsc escapes a description for a _describe entry or an
// _arguments message, where a colon ends a field.
func zshDescEsc(s string) string {
	return strings.NewReplacer(`\`, `\\`, ":", `\:`).Replace(s)
}

// zshValEsc escapes a _describe value, where a colon ends the value.
func zshValEsc(s string) string { return zshDescEsc(s) }

// zshOptDescEsc escapes an option description, between [ and ].
func zshOptDescEsc(s string) string {
	return strings.NewReplacer(`\`, `\\`, "[", `\[`, "]", `\]`).Replace(s)
}
