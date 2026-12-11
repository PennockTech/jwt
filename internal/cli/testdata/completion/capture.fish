# capture.fish SCRIPT LINE: load the completion SCRIPT (or, if SCRIPT is a
# directory, autoload jwt.fish from it through $fish_complete_path), ask
# fish what it would offer for LINE with the cursor at its end, and print
# each match as "match -- description", then "#d DESCRIPTION" for each
# description.  Run as fish --no-config.  The tests in complete_test.go
# drive it.  complete -C is what fish's own TAB uses, so no terminal is
# needed.

# fish autoloads completions only for a command that exists.
function jwt
end
if test -d $argv[1]
    set fish_complete_path $argv[1]
else
    source $argv[1]
end
set -l out (complete -C $argv[2])
for l in $out
    string replace -- \t ' -- ' $l
end
for l in $out
    string match -q -- '*'\t'?*' $l
    and printf '#d %s\n' (string split -m1 -- \t $l)[2]
end | sort -u
