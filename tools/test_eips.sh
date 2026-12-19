#!/bin/sh
# Runs the official tests of each EIP, and prints how many pass.
#
#     tools/test_eips.sh CONFORMANCE FIXTURES [--hegota-devnet-0]
#
# CONFORMANCE is the program from tests/conformance, and FIXTURES the folder that
# fixtures_develop.tar.gz of execution-spec-tests unpacks to. The archive for
# hegota-devnet-0 needs the option.
set -eu
for kind in state blockchain; do
    find "$2/${kind}_tests" -type d -name 'eip*' | sort | while read -r folder; do
        # It exits with 1 if a folder has only tests for older forks.
        result=$("$1" "$kind" ${3:+"$3"} "$folder" | tail -n 1) || true
        echo "$kind ${folder#"$2/${kind}_tests/"}: $result"
    done
done
