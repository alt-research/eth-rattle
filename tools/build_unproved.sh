#!/bin/bash
# Compiles a program and everything below it with a Rattle compiler, without
# any proofs:
#
#     tools/build_unproved.sh COMPILER RATTLE/library PROGRAM FOLDER
#
# COMPILER is build/rattle in Rattle's checkout. The first stage of its
# bootstrap, build/stage1/bootstrap, works too, long before the rest is done.
# PROGRAM is bin/import or tests/conformance. The program goes into FOLDER,
# which also keeps the compiled library for the next time.
set -euo pipefail
compiler=$(realpath "$1") library=$(realpath "$2") program=$3
mkdir -p "$4"
out=$(realpath "$4")
cd "$(dirname "$0")/.."

system=(core os access heap global alloc std)
names=$(IFS=,; echo "${system[*]}")
declare -A seen
objects=()

# Runs one step for a crate, given the crates that it can use.
step() {
    local kind=$1 name=$2 root=$3 options=() below
    shift 3
    for below in "$@"; do
        options+=(--interface "$out/$below.interface")
        options+=(--codegen-interface "$out/$below.codegen-interface")
    done
    [ "$kind" != object ] || options+=(--baseline)
    "$compiler" "$kind" --library-crates "$names" --crate-name "$name" \
        --output "$out/$name.$kind" "${options[@]}" "$root"
}

compile() {
    echo "$1"
    step interface "$@"
    step codegen-interface "$@"
    step object "$@"
}

# Compiles a package after the packages that its BUILD.bazel names.
add() {
    local folder=$1 name=${1##*/} below=() dependency root
    [ -z "${seen[$name]:-}" ] || return 0
    seen[$name]=1
    for dependency in $(sed -En 's|.*"//crates/([^"]*)".*|\1|p' "$folder/BUILD.bazel"); do
        add "crates/$dependency"
        below+=("$dependency")
    done
    root=$folder/src/lib.rs
    [ -e "$root" ] || root=$folder/src/main.rs
    compile "$name" "$root" "${system[@]}" ${below[@]+"${below[@]}"}
    objects+=("$out/$name.object")
}

below=()
for name in "${system[@]}"; do
    [ -e "$out/$name.object" ] ||
        compile "$name" "$library/$name/src/lib.rt" ${below[@]+"${below[@]}"}
    below+=("$name")
    objects+=("$out/$name.object")
done
add "$program"

name=${program##*/}
"$compiler" link --unproved --library-crates "$names" --crate-name "$name" \
    --output "$out/$name" "${objects[@]}"
chmod +x "$out/$name"
