#!/bin/bash
# Puts another program into running nodes, one after another: swap.sh CLIENT el-2-eth-rattle-lighthouse...
# Says how long each takes to get to the head of the first node again.
set -u
program=$1; shift
container() { docker ps --format '{{.Names}}' | grep "^$1" | head -1; }
head_of() {
    curl -s -m 3 -H 'Content-Type: application/json' "http://$(docker port "$1" 8545 | head -1)" \
        -d '{"jsonrpc":"2.0","id":1,"method":"eth_blockNumber","params":[]}' | jq -r .result
}
geth=$(container el-1-)
for name in "$@"; do
    node=$(container "$name--")
    docker cp -q "$program" "$node:/usr/local/bin/client"
    docker restart -t 15 "$node" > /dev/null
    start=$SECONDS
    for _ in $(seq 300); do
        head=$(head_of "$node" 2> /dev/null)
        [ -n "$head" ] && [ "$head" = "$(head_of "$geth")" ] && break
        sleep 1
    done
    echo "$name is at $((head)) after $((SECONDS - start)) s"
done
