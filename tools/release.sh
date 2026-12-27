#!/bin/bash
# Packs the programs with proofs for a release:
#
#     bazel build //...
#     tools/release.sh FOLDER
#
# It writes eth-rattle-vVERSION-x86_64-linux.tar.gz and SHA256SUMS to FOLDER, and stops if a
# program isn't the very file that its verdict is about, or if something here isn't committed.
# The same commit gives the same archive. docs/RELEASES.md has the steps.
set -euo pipefail
mkdir -p "$1"
out=$(realpath "$1")
cd "$(dirname "$0")/.."

if [ -n "$(git status --porcelain)" ]; then
    echo "there are changes that aren't committed" >&2
    exit 1
fi
version=$(sed -n 's/^version = "\(.*\)"$/\1/p' Cargo.toml | head -1)
if ! grep -q "^pub const VERSION: &str = \"$version\";" crates/node/src/answer.rs; then
    echo "the client doesn't say that it is $version" >&2
    exit 1
fi
name=eth-rattle-v$version-x86_64-linux
folder=$(mktemp -d)
trap 'rm -rf "$folder"' EXIT
mkdir -p "$folder/$name/licenses/rattle-library"

for program in bin/client bin/stateless bin/import tests/conformance; do
    built=bazel-bin/$program/$(basename "$program")
    cmp "$built" "$built.verdict"
    install -m 755 "$built" "$folder/$name/$(basename "$program")"
done
install -m 644 LICENSE THIRD_PARTY.md "$folder/$name"
sed "s/@VERSION@/$version/g; s/@COMMIT@/$(git rev-parse HEAD)/g" tools/release.md > "$folder/$name/README.md"

# The licenses of what is compiled into the programs.
licenses=$folder/$name/licenses
install -m 644 ../rattle/LICENSE "$licenses/rattle"
install -m 644 ../rattle/rattle/NOTICE "$licenses/rattle-notice"
(
    cd ../rattle/rattle/library
    find . -path '*third_party/*' -type f \( -name 'LICENSE*' -o -name 'COPY*' -o -name 'NOTICE*' \
        -o -name 'UNLICENSE*' \) -exec cp --parents {} "$licenses/rattle-library" \;
)
chmod -R u=rwX,go=rX "$folder/$name"
tar -C "$folder" --sort=name --owner=0 --group=0 --numeric-owner \
    --mtime="@$(git log -1 --format=%ct)" -cf - "$name" | gzip -9n > "$out/$name.tar.gz"
cd "$out"
sha256sum "$name.tar.gz" > SHA256SUMS
cat SHA256SUMS
