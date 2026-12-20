#!/bin/sh
# Starts a private network: up.sh CLIENT [NAME]. CLIENT is a program that is built already.
set -eu
here=$(dirname "$0")
folder=$(mktemp -d)
trap 'rm -r "$folder"' EXIT
cp "$here/Dockerfile" "$here/start.py" "$folder/"
cp "$1" "$folder/client"
docker build -q -t eth-rattle:local "$folder"
# A commit that worked, since the package changes often. Kurtosis wants the whole hash.
kurtosis run --enclave "${2:-rattle}" --image-download missing \
    --args-file "$here/network.yaml" \
    github.com/ethpandaops/ethereum-package@676b35b7ba2948121387b3793fb0464d76c5b5c1
