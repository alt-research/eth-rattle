#!/bin/sh
# Adds eth-rattle to a clone of https://github.com/ethereum/hive, with a program that is
# built already: setup.sh HIVE CLIENT
set -eu
here=$(dirname "$0")
folder=$1/clients/eth-rattle
mkdir -p "$folder"
cp "$here/Dockerfile" "$here/hive.yaml" "$here/enode.sh" "$here/start.py" "$folder/"
cp "$2" "$folder/client"
# Suites that don't bring a first block of their own get the one that Geth gets.
cp "$1/clients/go-ethereum/genesis.json" "$folder/genesis.json"
