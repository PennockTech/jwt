#!/usr/bin/env bash
# capture.bash SCRIPT LINE: load the completion SCRIPT, set the COMP_*
# variables as bash would for LINE with the cursor at its end, run the
# completion function, and print each reply as the whole word it makes
# (readline replaces only the text after the last COMP_WORDBREAKS
# character), one per line, then "#opt X" for each compopt option set.  The tests in complete_test.go drive it.

compopt() { while [[ $1 == -o ]]; do printf '#opt %s\n' "$2" >>"$_capture_opts"; shift 2; done; }
_capture_opts=$(mktemp)
trap 'rm -f "$_capture_opts"' EXIT

source "$1"
line=$2
COMP_LINE=$line
COMP_POINT=${#line}
COMP_WORDS=()
breaks=${COMP_WORDBREAKS//[[:space:]]/}
word= type=
for (( i = 0; i < ${#line}; i++ )); do
  ch=${line:i:1}
  if [[ $ch == [[:space:]] ]]; then
    [[ -n $word ]] && COMP_WORDS+=("$word")
    word= type=
  elif [[ $breaks == *"$ch"* ]]; then
    if [[ $type != b ]]; then
      [[ -n $word ]] && COMP_WORDS+=("$word")
      word=
    fi
    word+=$ch type=b
  else
    if [[ $type == b ]]; then
      COMP_WORDS+=("$word")
      word=
    fi
    word+=$ch type=w
  fi
done
COMP_WORDS+=("$word")
COMP_CWORD=$(( ${#COMP_WORDS[@]} - 1 ))
COMPREPLY=()
_jwt jwt "${COMP_WORDS[COMP_CWORD]}" "${COMP_WORDS[COMP_CWORD-1]}"
lw=${line##*[[:space:]]}
rl=${line##*[$COMP_WORDBREAKS]}
before=${line:0:${#line}-${#rl}}
# readline keeps its special prefixes, @ and $, in the word it replaces.
[[ $before == *[@\$] ]] && rl=${before: -1}$rl
head=${lw:0:${#lw}-${#rl}}
for r in "${COMPREPLY[@]}"; do
  printf '%s\n' "$head$r"
done
sort -u "$_capture_opts"
