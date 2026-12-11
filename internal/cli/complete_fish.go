package cli

import (
	"fmt"
	"strings"
)

// fishScript writes the fish completion: the data generated per command,
// and a small engine, like bash's, that follows the parser's rules
// (getopt.go).  fish asks one function, __jwt_complete, for every word;
// it prints whole words with a tab and a description, and fish matches
// them against the word being completed.
func fishScript(specs []*cmdSpec) string {
	g := &fishGen{lists: map[string]int{}}
	var b strings.Builder
	b.WriteString(`# fish completion for jwt ` + version() + `, written by 'jwt completion fish'.
#
# Install as ~/.config/fish/completions/jwt.fish, or load it into a
# running shell with: jwt completion fish | source
#
# Each kind of value completes through a
# function __jwt_type_TAG, defined below only if it is not defined
# already: define your own first to change one.  Nothing here runs jwt:
# everything is generated into this file.

`)
	// Commands, aliases, groups, help topics.
	b.WriteString("function __jwt_commands\n    printf '%s\\t%s\\n' \\\n")
	var rows []string
	var aliasCases, groupCases []string
	for _, s := range specs {
		rows = append(rows, fsq(s.name)+" "+fsq(s.summary))
		for _, a := range s.aliases {
			rows = append(rows, fsq(a)+" "+fsq("the same as "+s.name))
			aliasCases = append(aliasCases, fmt.Sprintf("        case %s\n            echo %s", fsq(a), fsq(s.name)))
		}
		if len(s.subs) > 0 {
			var subs []string
			for _, sub := range s.subs {
				subs = append(subs, fsq(sub.name)+" "+fsq(subSummaries[sub.path]))
			}
			groupCases = append(groupCases, fmt.Sprintf("        case %s\n            printf '%%s\\t%%s\\n' %s", fsq(s.name), strings.Join(subs, " ")))
		}
	}
	b.WriteString("        " + strings.Join(rows, " \\\n        ") + "\nend\n\n")
	rows = nil
	for _, t := range helpTopics() {
		rows = append(rows, fsq(t.name)+" "+fsq(t.summary))
	}
	b.WriteString("function __jwt_topics\n    printf '%s\\t%s\\n' \\\n        " + strings.Join(rows, " \\\n        ") + "\nend\n\n")
	fmt.Fprintf(&b, "# __jwt_canon NAME: the command an alias names.\nfunction __jwt_canon\n    switch $argv[1]\n%s\n        case '*'\n            echo $argv[1]\n    end\nend\n\n", strings.Join(aliasCases, "\n"))
	fmt.Fprintf(&b, "# __jwt_subs NAME: the sub-commands of a command that has them.\nfunction __jwt_subs\n    switch $argv[1]\n%s\n        case '*'\n            return 1\n    end\nend\n\n", strings.Join(groupCases, "\n"))

	// Per-command data.
	var data strings.Builder
	data.WriteString("# __jwt_spec PATH: load the options and operands of a command.\nfunction __jwt_spec\n")
	data.WriteString("    set -g __jwt_names -h --help\n    set -g __jwt_other --help -h\n    set -g __jwt_vals '' ''\n    set -g __jwt_rep 0 0\n    set -g __jwt_descs 'show usage' 'show usage'\n")
	data.WriteString("    switch $argv[1]\n")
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
	data.WriteString("        case '*'\n            return 1\n    end\nend\n\n")
	b.WriteString(data.String())

	b.WriteString("# __jwt_list N: the values of list N, each with its description.\nfunction __jwt_list\n    switch $argv[1]\n")
	for i, l := range g.order {
		fmt.Fprintf(&b, "        case %d\n            printf '%%s\\t%%s\\n' %s\n", i+1, l)
	}
	b.WriteString("    end\nend\n\n")

	// Hooks: one function per kind.
	b.WriteString("# The kinds of value.  Each __jwt_type_TAG prints the words that\n# complete WORD (its first argument), each after PREFIX (its second).\n")
	for _, tag := range sortedKinds() {
		k := kinds[tag]
		fn := "__jwt_type_" + funcName(tag)
		var body string
		switch k.act {
		case actFiles:
			if k.url {
				body = "string match -q -- '*:*' $argv[1]\n    or __jwt_files $argv " + fsq(k.what) + "\n    __jwt_url $argv"
			} else {
				body = "__jwt_files $argv " + fsq(k.what)
			}
		case actEnv:
			body = "for v in (set --names --export)\n        printf '%s%s\\t%s\\n' $argv[2] $v " + fsq(k.what) + "\n    end"
		case actZones:
			body = `printf '%s%s\t%s\n' $argv[2] UTC 'Coordinated Universal Time' $argv[2] local 'the local time zone'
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
    end`
		case actChoices:
			body = "__jwt_choose $argv"
		case actURL:
			body = "__jwt_url $argv"
		case actText:
			body = "# " + k.what + ": nothing to offer.\n    return 0"
		case actTokens:
			body = `switch $__jwt_mode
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
    end`
		case actHelp:
			body = `if test $__jwt_nops -eq 0
        __jwt_commands
        __jwt_topics
    else
        __jwt_subs (__jwt_canon $__jwt_prev)
    end`
		}
		fmt.Fprintf(&b, "functions -q %s\nor function %s\n    %s\nend\n\n", fn, fn, body)
	}

	b.WriteString(fishEngine)
	return b.String()
}

type fishGen struct {
	lists map[string]int
	order []string
}

func (g *fishGen) list(cs []choice) int {
	var vals []string
	for _, c := range cs {
		vals = append(vals, fsq(c.value)+" "+fsq(c.desc))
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
func (g *fishGen) valueSpec(tag string, cs []choice, sep string) string {
	if kinds[tag].act != actChoices {
		return tag
	}
	v := fmt.Sprintf("%s %d", tag, g.list(cs))
	if sep != "" {
		v += " " + sep
	}
	return v
}

func (g *fishGen) command(b *strings.Builder, s *cmdSpec) {
	names := []string{s.path}
	if !strings.Contains(s.path, " ") {
		names = append(names, describeAliases(s.name)...)
	}
	for i, n := range names {
		names[i] = fsq(n)
	}
	fmt.Fprintf(b, "        case %s\n", strings.Join(names, " "))
	for _, o := range s.opts {
		short := ""
		if o.short != 0 {
			short = "-" + string(o.short)
		}
		val := ""
		if o.value {
			val = g.valueSpec(o.kind, o.choices, o.sep)
		}
		rep := "0"
		if o.repeat {
			rep = "1"
		}
		fmt.Fprintf(b, "            __jwt_opt %s %s %s %s %s\n", fsq(short), fsq("--"+o.long), fsq(val), rep, fsq(o.desc))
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
	fmt.Fprintf(b, "            set -g __jwt_op %s %d %d %s\n", opKind, op.max, stdin, opList)
}

// fsq quotes s for fish, in single quotes, where only \ and ' are special.
func fsq(s string) string {
	return "'" + strings.NewReplacer(`\`, `\\`, `'`, `\'`).Replace(s) + "'"
}

// fishEngine completes from the data above.
const fishEngine = `# __jwt_opt SHORT LONG VALUE REPEAT DESCRIPTION: an option of the command.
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
`
