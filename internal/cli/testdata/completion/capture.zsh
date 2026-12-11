#!/usr/bin/env zsh
# capture.zsh SCRIPT LINE: load the completion SCRIPT (or, if SCRIPT is a
# directory, autoload _jwt from it through $fpath) into an interactive
# zsh in a pseudo-terminal, type LINE, press TAB, and print what
# completion offers: one match per line ("match -- description"), and
# "#x TEXT" for each message.  The tests in complete_test.go drive it.
# The technique is that of zsh-capture-completion (Valodim).

emulate -L zsh
# CAPTURE_XTRACE=1 traces this script on stderr, with times.
if [[ -n $CAPTURE_XTRACE ]]; then
  PS4='+%D{%H:%M:%S.%.} %N:%i> '
  setopt xtrace
fi
zmodload zsh/zpty || exit 2
script=$1 line=$2

# The setup is a file that the shell under test sources, so that little
# passes through the pty before that shell reads it: on macOS a pty's
# buffers hold about 1KB, and a longer write blocks while the shell
# blocks writing output that nobody is reading yet.
export CAPTURE_SCRIPT=$script
zpty z zsh -f -i
zpty -w z "source ${(q)${0:A:h}}/setup.zsh"
zpty -w z "$line"$'\t'

# Read until the second NUL (the comppostfuncs one), then delete the pty.
# The inner shell does not exit by itself: macOS discards what a pty's
# child wrote but its parent has not read once the child exits, and
# zpty -r need not stop at the end of output there.  Give up after
# $CAPTURE_TIMEOUT seconds (30 by default), showing what came.
zmodload zsh/zselect
local out chunk
integer limit=${CAPTURE_TIMEOUT:-30}
integer deadline=$(( SECONDS + limit ))
while [[ $out != *$'\0'*$'\0'* ]]; do
  if zpty -r -t z chunk; then
    out+=$chunk
  elif (( SECONDS > deadline )); then
    print -r -u2 -- "capture.zsh: zsh $ZSH_VERSION: no completion after $limit seconds; output was:"
    print -r -u2 -- "${(V)out[-2000,-1]}"
    zpty -d z
    exit 3
  else
    zselect -t 2 # 20ms
  fi
done
zpty -d z
local -a parts
parts=("${(@ps:\0:)out}")
(( $#parts >= 3 )) || exit 2
for l in "${(@f)parts[2]}"; do
  l=${l%$'\r'}
  [[ -n $l ]] && print -r -- "$l"
done
exit 0
