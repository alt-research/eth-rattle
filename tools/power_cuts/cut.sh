#!/bin/bash
# What does a client have after a power cut?
#
#     tools/power_cuts/cut.sh CLIENT CHAIN CUTS [MOUNT_OPTIONS]
#
# 16 clients write to a disk that is one big file. At some moment that disk is frozen, without
# telling its file system, and the file is copied. The copy has only what had reached the disk by
# then. After CUTS such copies, clients start from each of them, as after a restart.
#
# CHAIN is the folder `cmd/devp2p/internal/ethtest/testdata` of go-ethereum. This needs Linux,
# root for the disk, and about 2 GB for each cut. A drive that loses what it has in its own
# memory, though it has said that it is written, is something that this can't show.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
[ $# -ge 3 ] || { sed -n '2,12p' "$0"; exit 2; }
client=$(realpath "$1") chain=$(realpath "$2") cuts=$3 options=${4:-commit=30}
work=$(mktemp -d "$PWD/power-cuts.XXXXXX")
name=$(basename "$work" | tr . -)
runner='' loop=''

stop_clients() {
    [ -n "$runner" ] && kill -KILL "$runner" 2>/dev/null
    runner=''
    # Only those with a folder on this disk.
    pkill -KILL -f -- "--data $work/" 2>/dev/null
    sleep 1
}
finish() {
    set +e
    sudo dmsetup resume "$name" 2>/dev/null
    stop_clients
    sudo umount "$work/copy" "$work/disk" 2>/dev/null
    sudo dmsetup remove "$name" 2>/dev/null
    [ -n "$loop" ] && sudo losetup -d "$loop"
    rm -rf "$work"
}
trap finish EXIT

mkdir "$work/disk" "$work/copy"
truncate -s 12G "$work/disk.img"
loop=$(sudo losetup --show -f "$work/disk.img")
echo "0 $(sudo blockdev --getsz "$loop") linear $loop 0" | sudo dmsetup create "$name"
sudo mkfs.ext4 -q "/dev/mapper/$name"
sudo mount -o "$options" "/dev/mapper/$name" "$work/disk"
sudo chmod 777 "$work/disk"

python3 "$here/clients.py" run "$client" "$chain" "$work/disk/all" 16 "$RANDOM" > "$work/said" &
runner=$!
# So that the shell doesn't tell when it is killed.
disown
for cut in $(seq "$cuts"); do
    sleep $((4 + RANDOM % 9)).$((RANDOM % 10))
    cp "$work/said" "$work/said-$cut"
    sudo dmsetup suspend --nolockfs "$name"
    cp --sparse=always "$work/disk.img" "$work/copy-$cut.img"
    sudo dmsetup resume "$name"
done
stop_clients

result=0
for cut in $(seq "$cuts"); do
    sudo mount -o loop "$work/copy-$cut.img" "$work/copy"
    echo "cut $cut:"
    python3 "$here/clients.py" check "$client" "$chain" "$work/copy/all" "$work/said-$cut" || result=1
    sudo umount "$work/copy"
    rm "$work/copy-$cut.img"
done
exit $result
