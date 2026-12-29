#!/bin/sh
# Runs the official tests of each EIP, and prints how many pass.
#
#     tools/test_eips.sh CONFORMANCE FIXTURES [--hegota-devnet-0]
#
# CONFORMANCE is the program from tests/conformance, and FIXTURES the folder that
# fixtures_develop.tar.gz of execution-spec-tests unpacks to. The archive for
# hegota-devnet-0 needs the option.
set -eu
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
status=0
for kind in state blockchain; do
    root="$2/${kind}_tests"
    if ! find "$root" -type d -name 'eip*' > "$work/folders"; then
        status=1
        continue
    fi
    if [ ! -s "$work/folders" ]; then
        echo "No EIP folders in $root" >&2
        status=1
        continue
    fi
    sort "$work/folders" > "$work/sorted"
    while IFS= read -r folder; do
        code=0
        "$1" "$kind" ${3:+"$3"} "$folder" > "$work/report" || code=$?
        result=$(tail -n 1 "$work/report")
        printf '%s %s: %s\n' "$kind" "${folder#"$root/"}" "$result"

        # conformance also exits with 1 when it skipped every fork.
        if [ "$code" -eq 1 ] && [ "$result" = "0 passed, 0 failed" ] &&
            grep -Eq '^skipped [1-9][0-9]*: (fork|network) ' "$work/report"; then
            continue
        fi
        if [ "$code" -ne 0 ]; then
            status=1
        fi
    done < "$work/sorted"
done
exit "$status"
