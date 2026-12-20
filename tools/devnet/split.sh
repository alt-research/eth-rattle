#!/bin/bash
# Parts a private network of six nodes into two halves: split.sh SECONDS. The nodes 1 to 3 can't
# reach the nodes 4 to 6 for so long. Then it says when all have the same head again.
# It needs root for a table of rules at the bridge between the containers, and takes it away again.
set -u
first=(); second=(); nodes=()
for name in $(docker ps --format '{{.Names}}' | grep -E '^(el|cl|vc)-[1-6]-'); do
    ip=$(docker inspect "$name" | jq -r '.[0].NetworkSettings.Networks | to_entries[0].value.IPAddress')
    case $name in ?l-[456]-* | vc-[456]-*) second+=("$ip") ;; *) first+=("$ip") ;; esac
    case $name in el-*) nodes+=("${name%%--*} $ip") ;; esac
done
list() { local IFS=,; echo "$*"; }
apart() {
    sudo nft -f - <<RULES
table bridge split {
  set a { type ipv4_addr; elements = { $(list "${first[@]}") } }
  set b { type ipv4_addr; elements = { $(list "${second[@]}") } }
  chain c {
    type filter hook forward priority 0
    ip saddr @a ip daddr @b drop
    ip saddr @b ip daddr @a drop
  }
}
RULES
}
together() { sudo nft delete table bridge split 2>/dev/null; }
head_of() {
    curl -s -m 3 -H 'Content-Type: application/json' "http://$1:8545" \
        -d '{"jsonrpc":"2.0","id":1,"method":"eth_getBlockByNumber","params":["latest",false]}' |
        jq -r '.result | .number + " " + .hash'
}
show() {
    local node head
    for node in "${nodes[@]}"; do
        head=$(head_of "${node#* }")
        printf '  %-28s %d %.12s\n' "${node% *}" "${head% *}" "${head#* }"
    done
}
trap together EXIT
echo "before:"; show
apart || exit 1
sleep "$1"
echo "after $1 s apart:"; show
together
start=$SECONDS
for _ in $(seq 900); do
    heads=$(for node in "${nodes[@]}"; do head_of "${node#* }"; done | sort -u | wc -l)
    [ "$heads" = 1 ] && break
    sleep 2
done
echo "$((SECONDS - start)) s after that, with $heads different heads:"; show
