#!/bin/sh
# Starts a private network: up.sh CLIENT [NAME [CONFIG]]. CLIENT is a program that is built already.
set -eu
here=$(dirname "$0")
folder=$(mktemp -d)
trap 'rm -rf "$folder"' EXIT
mkdir "$folder/image" "$folder/package"
cp "$here/Dockerfile" "$here/start.py" "$folder/image/"
cp "$1" "$folder/image/client"
docker build -q -t eth-rattle:local "$folder/image"
# A commit that worked, since the package changes often.
commit=676b35b7ba2948121387b3793fb0464d76c5b5c1
curl -sSfL "https://github.com/ethpandaops/ethereum-package/archive/$commit.tar.gz" |
    tar xz -C "$folder/package" --strip-components 1
python3 "$here/package.py" "$folder/package"
kurtosis run --enclave "${2:-rattle}" --image-download missing \
    --args-file "${3:-$here/network.yaml}" "$folder/package"
