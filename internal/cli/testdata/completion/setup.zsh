# setup.zsh: sourced by the shell under test that capture.zsh starts.
# $CAPTURE_SCRIPT is the completion script, or a directory to autoload _jwt
# from through $fpath.  The completion functions print what they offer:
# NUL before and after, "match -- description" lines, "#x" messages and
# "#X" group descriptions.

PROMPT= RPROMPT= PS2=
unset zle_bracketed_paste
if [[ -d $CAPTURE_SCRIPT ]]; then
  fpath=($CAPTURE_SCRIPT $fpath)
  autoload -Uz compinit && compinit -u -D
else
  autoload -Uz compinit && compinit -u -D
  source $CAPTURE_SCRIPT
fi
bindkey "^I" complete-word
null-line() { echo -n $'\0' }
compprefuncs=( null-line )
comppostfuncs=( null-line )
zstyle ':completion:*' list-grouped false
zstyle ':completion:*' insert-tab false
zstyle ':completion:*' list-separator ''
zstyle ':completion:*' format '%d'
zmodload zsh/zutil
compadd() {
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
}
