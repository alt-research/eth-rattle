"""Compares all nodes of a private network, and says who made which blocks."""

import collections
import json
import subprocess
import urllib.request


def get(url, body=None):
    request = urllib.request.Request(url, body, {"Content-Type": "application/json"})
    try:
        return json.load(urllib.request.urlopen(request, timeout=8))
    except (OSError, ValueError) as error:
        return {"error": str(error)}


def ask(url, method, *parameters):
    call = {"jsonrpc": "2.0", "id": 1, "method": method, "params": parameters}
    return get(url, json.dumps(call).encode()).get("result")


def docker(*words):
    return subprocess.run(["docker", *words], capture_output=True, text=True, check=True).stdout


def nodes():
    """The addresses of all nodes, by their names."""
    out = {}
    for name in sorted(docker("ps", "-a", "--format", "{{.Names}}").split()):
        short = name.split("--")[0]
        if not (short[:3] in ("el-", "cl-") and short[3].isdigit()):
            continue
        found = json.loads(docker("inspect", name))[0]
        if not found["State"]["Running"]:
            print(short, "HAS STOPPED with", found["State"]["ExitCode"])
            continue
        out[short] = next(iter(found["NetworkSettings"]["Networks"].values()))["IPAddress"]
    return out


def compare(nodes):
    """Compares the last 400 blocks of all that are near the newest one. Gives one of these
    nodes, and the last block that all of them have."""
    heads = {}
    for name, url in nodes.items():
        head = ask(url, "eth_getBlockByNumber", "latest", False)
        if not head:
            print("%-28s doesn't answer" % name)
            continue
        heads[url] = int(head["number"], 16)
        peers = int(ask(url, "net_peerCount") or "0x0", 16)
        print("%-28s head %5d %s  %d peers" % (name, heads[url], head["hash"][:12], peers))
    best = max(heads.values())
    late = [url for url, head in heads.items() if head < best - 10]
    for url in late:
        del heads[url]
    if late:
        print("%d nodes are more than 10 blocks behind, and count no longer" % len(late))
    last = min(heads.values())
    different = []
    for number in range(max(0, last - 400), last + 1):
        blocks = [ask(url, "eth_getBlockByNumber", hex(number), False) or {} for url in heads]
        if len({block.get("hash") for block in blocks}) > 1:
            different.append(number)
    print("up to block %d, %d have different hashes %s" % (last, len(different), different[:9]))
    return next(iter(heads)), last


def count(url, last):
    """Says who made the blocks."""
    made = collections.defaultdict(lambda: [0, 0, 0])
    for number in range(1, last + 1):
        block = ask(url, "eth_getBlockByNumber", hex(number), False)
        extra = bytes.fromhex(block["extraData"][2:]).decode("ascii", "replace")
        one = made["".join(c if c.isprintable() else "." for c in extra)]
        one[0] += 1
        one[1] += len(block["transactions"])
        one[2] += int(block["gasUsed"], 16)
    for extra, (blocks, transactions, gas) in sorted(made.items(), key=lambda one: -one[1][0]):
        million = gas / blocks / 1e6
        print("  %-34r %4d blocks, %6d transactions, %.1f million gas each"
              % (extra, blocks, transactions, million))


def main():
    found = nodes()
    clients = {name: "http://%s:8545" % ip for name, ip in found.items() if name[0] == "e"}
    count(*compare(clients))
    for name, ip in found.items():
        if name[0] == "c":
            state = get("http://%s:4000/eth/v1/node/syncing" % ip).get("data", {})
            path = "/eth/v1/beacon/states/head/finality_checkpoints"
            final = get("http://%s:4000%s" % (ip, path)).get("data", {}).get("finalized", {})
            print("%-28s slot %s, syncing %s, optimistic %s, final epoch %s" % (
                name, state.get("head_slot"), state.get("is_syncing"),
                state.get("is_optimistic"), final.get("epoch")))


if __name__ == "__main__":
    main()
