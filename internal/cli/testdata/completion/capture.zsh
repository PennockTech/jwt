#!/usr/bin/env zsh
# capture.zsh SCRIPT LINE: load the completion SCRIPT (or, if SCRIPT is a
# directory, autoload _jwt from it through $fpath) into an interactive
# zsh in a pseudo-terminal, type LINE, press TAB, and print what
# completion offers: one match per line ("match -- description"), and
# "#x TEXT" for each message.  The tests in complete_test.go drive it.
# The technique is that of zsh-capture-completion (Valodim).

emulate -L zsh
zmodload zsh/zpty || exit 2
script=$1 line=$2

zpty z zsh -f -i
zpty -w z 'PROMPT= RPROMPT= PS2=; unset zle_bracketed_paste'
if [[ -d $script ]]; then
  zpty -w z "fpath=(${(q)script} \$fpath)"
  zpty -w z 'autoload -Uz compinit && compinit -u -D'
else
  zpty -w z 'autoload -Uz compinit && compinit -u -D'
  zpty -w z "source ${(q)script}"
fi
zpty -w z 'bindkey "^I" complete-word'
zpty -w z 'null-line() { echo -n $'"'"'\0'"'"' }'
zpty -w z 'compprefuncs=( null-line )'
zpty -w z 'comppostfuncs=( null-line exit )'
zpty -w z "zstyle ':completion:*' list-grouped false"
zpty -w z "zstyle ':completion:*' insert-tab false"
zpty -w z "zstyle ':completion:*' list-separator ''"
zpty -w z "zstyle ':completion:*' format '%d'"
zpty -w z 'zmodload zsh/zutil'
zpty -w z 'compadd() {
  if [[ ${@[1,(i)(-|--)]} == *-(O|A|D)\ * ]]; then
    builtin compadd "$@"
    return $?
  fi
  local -a __hits __dscr __x __X
  zparseopts -E -a __x x:
  zparseopts -E -a __X X:
  (( $#__x )) && print -r -- "#x $__x[2]"
  (( $#__X )) && print -r -- "#X $__X[2]"
  builtin compadd -A __hits "$@"
  local ret=$?
  zparseopts -E -a __dscr d:
  if (( $#__dscr )); then __dscr=( "${(@P)${__dscr[2]}}" ); fi
  local h d dscr
  for h in "${__hits[@]}"; do
    dscr=
    for d in "${__dscr[@]}"; do
      if [[ $d == "$h" || $d == "$h "* ]]; then
        d=${d#"$h"}
        d=${${d##[[:space:]]#}%%[[:space:]]#}
        [[ -n $d ]] && dscr=" -- $d"
        break
      fi
    done
    print -r -- "$IPREFIX$h$dscr"
  done
  builtin compadd "$@"
  return ret
}'
zpty -w z "$line"$'\t'

local out
out=$(while zpty -r z; do :; done)
local -a parts
parts=("${(@ps:\0:)out}")
(( $#parts >= 3 )) || exit 2
for l in "${(@f)parts[2]}"; do
  l=${l%$'\r'}
  [[ -n $l ]] && print -r -- "$l"
done
exit 0
