"""Saves blocks with their witnesses, for bin/stateless, from a node that can't make witnesses:

    python3 tools/build_witnesses.py URL FOLDER COUNT [FIRST [STEP]]

This is for networks that have Amsterdam, since it takes a block's access list to know what
the block reads. URL is a node's JSON-RPC server with `eth_getBlockAccessList`, `eth_getProof`
and `eth_getRawTransactionByHash`. It starts with block FIRST, or a few blocks before the
newest one, and takes every block, or one in STEP. Reth proves only the states of the last 128
blocks. A block takes longer here than the 12 seconds to the next one, and public nodes limit
how much one may ask, so without a STEP it soon falls behind.

Nothing in the files has to be trusted (see bin/stateless).

If a block removes something from a trie, it can also need what is beside that. This finds it
in the state after the block if it is a leaf, and otherwise the witness isn't complete:
`stateless` then says what it lacks.
"""

import json
import os
import subprocess
import sys
import time

AT_ONCE = 25


def post(url, body):
    """The answers to a list of requests, or None if there are none after a few tries."""
    # curl, since the Python that macOS comes with is too old for some servers.
    command = ["curl", "-sS", "--compressed", "--max-time", "90", "--max-filesize", "200000000"]
    command += ["-A", "json-rpc-client/1.0", "-H", "content-type: application/json"]
    command += ["--data-binary", "@-", "--url", url]
    for pause in (1, 3, 10, 30, 60):
        answer = subprocess.run(command, input=json.dumps(body).encode(), capture_output=True)
        try:
            found = json.loads(answer.stdout)
            if isinstance(found, list):
                return found
            problem = found
        except ValueError:
            problem = answer.stderr.decode(errors="replace") or "the answer isn't JSON"
        print(f"{str(problem)[:150]}", file=sys.stderr)
        time.sleep(pause)
    return None


def ask(url, requests):
    """The results of requests, each with a method and parameters. All have to be there."""
    results = [None] * len(requests)
    left = list(range(len(requests)))
    problem = None
    for _ in range(8):
        for start in range(0, len(left), AT_ONCE):
            body = []
            for i in left[start : start + AT_ONCE]:
                method, params = requests[i]
                body.append({"jsonrpc": "2.0", "id": i, "method": method, "params": params})
            for answer in post(url, body) or []:
                if answer.get("result") is not None:
                    results[answer["id"]] = answer["result"]
                else:
                    problem = answer.get("error")
        left = [i for i in left if results[i] is None]
        if not left:
            return results
        print(f"{len(left)} left: {str(problem)[:150]}", file=sys.stderr)
        time.sleep(10)
    sys.exit(f"no answer to {requests[left[0]]}: {problem}")


# RLP, as much as this needs.


def head(size, base):
    if size < 56:
        return bytes([base + size])
    length = size.to_bytes((size.bit_length() + 7) // 8, "big")
    return bytes([base + 55 + len(length)]) + length


def encode(value):
    if isinstance(value, list):
        payload = b"".join(map(encode, value))
        return head(len(payload), 0xC0) + payload
    if len(value) == 1 and value[0] < 0x80:
        return value
    return head(len(value), 0x80) + value


def decode(data, at=0):
    """A value, and where the next one starts."""
    first = data[at]
    if first < 0x80:
        return data[at : at + 1], at + 1
    is_list = first >= 0xC0
    size = first - (0xC0 if is_list else 0x80)
    at += 1
    if size > 55:
        length = size - 55
        size = int.from_bytes(data[at : at + length], "big")
        at += length
    end = at + size
    if not is_list:
        return data[at:end], end
    items = []
    while at < end:
        item, at = decode(data, at)
        items.append(item)
    return items, end


def number(text):
    value = int(text, 16)
    return value.to_bytes((value.bit_length() + 7) // 8, "big")


def plain(text):
    return bytes.fromhex(text[2:])


HEADER = [
    ("parentHash", plain),
    ("sha3Uncles", plain),
    ("miner", plain),
    ("stateRoot", plain),
    ("transactionsRoot", plain),
    ("receiptsRoot", plain),
    ("logsBloom", plain),
    ("difficulty", number),
    ("number", number),
    ("gasLimit", number),
    ("gasUsed", number),
    ("timestamp", number),
    ("extraData", plain),
    ("mixHash", plain),
    ("nonce", plain),
    ("baseFeePerGas", number),
    ("withdrawalsRoot", plain),
    ("blobGasUsed", number),
    ("excessBlobGas", number),
    ("parentBeaconBlockRoot", plain),
    ("requestsHash", plain),
    ("blockAccessListHash", plain),
    ("slotNumber", number),
]


def header(block):
    return [read(block[name]) for name, read in HEADER if name in block]


def encode_block(block, transactions):
    """The block as `debug_getRawBlock` gives it."""
    body = []
    for text in transactions:
        raw = plain(text)
        # One of type 0 is a list, and any other a string.
        body.append(raw if raw[0] >= 0xC0 else encode(raw))
    withdrawals = []
    for one in block["withdrawals"]:
        fields = [number(one["index"]), number(one["validatorIndex"]), plain(one["address"])]
        withdrawals.append(fields + [number(one["amount"])])
    payload = b"".join(body)
    parts = [encode(header(block)), head(len(payload), 0xC0) + payload, encode([])]
    parts.append(encode(withdrawals))
    payload = b"".join(parts)
    return head(len(payload), 0xC0) + payload


def before_removal(raw):
    """The nodes that a leaf or an extension can come from, if something was removed beside it
    and it was joined with what is above."""
    node, _ = decode(raw)
    if len(node) != 2:
        return
    path = node[0]
    is_leaf = path[0] >= 0x20
    nibbles = [path[0] & 15] if path[0] & 16 else []
    for byte in path[1:]:
        nibbles += [byte >> 4, byte & 15]
    for skipped in range(1, len(nibbles) + is_leaf):
        rest = nibbles[skipped:]
        flag = 2 if is_leaf else 0
        rest = [flag + 1] + rest if len(rest) % 2 else [flag, 0] + rest
        packed = bytes(rest[i] << 4 | rest[i + 1] for i in range(0, len(rest), 2))
        yield encode([packed, node[1]])


def proofs(url, wanted, at):
    """The nodes on the way to accounts and their slots, and the accounts themselves."""
    requests = []
    for address, slots in wanted.items():
        for start in range(0, max(len(slots), 1), 100):
            part = slots[start : start + 100]
            requests.append(("eth_getProof", [address, part, hex(at)]))
    nodes = set()
    accounts = ask(url, requests)
    for account in accounts:
        nodes.update(account["accountProof"])
        for slot in account["storageProof"]:
            nodes.update(slot["proof"])
    return nodes, accounts


EMPTY_CODE = "0xc5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"


def save(url, folder, at, known):
    """Writes the file for one block. `known` has the headers from earlier calls."""
    block, parent, accesses = ask(
        url,
        [
            ("eth_getBlockByNumber", [hex(at), False]),
            ("eth_getBlockByNumber", [hex(at - 1), False]),
            ("eth_getBlockAccessList", [hex(at)]),
        ],
    )
    wanted, removed = {}, {}
    for one in accesses:
        slots, zeros = list(one["storageReads"]), []
        for change in one["storageChanges"]:
            slot = change.get("key", change.get("slot"))
            slots.append(slot)
            last = change["changes"][-1]
            if int(last.get("value", last.get("newValue", last.get("postValue", "0x0"))), 16) == 0:
                zeros.append(slot)
        as_words = ["0x%064x" % int(slot, 16) for slot in slots]
        wanted[one["address"]] = as_words
        if zeros:
            removed[one["address"]] = ["0x%064x" % int(slot, 16) for slot in zeros]
    nodes, accounts = proofs(url, wanted, at - 1)
    after, _ = proofs(url, removed, at)
    for node in after:
        nodes.update("0x" + raw.hex() for raw in before_removal(plain(node)))
    with_code = [one["address"] for one in accounts if one["codeHash"] != EMPTY_CODE]
    codes = set(ask(url, [("eth_getCode", [one, hex(at - 1)]) for one in set(with_code)]))
    raw = ask(url, [("eth_getRawTransactionByHash", [name]) for name in block["transactions"]])
    # A block can ask for the hashes of the 256 before it.
    before = range(max(at - 256, 0), at)
    missing = [n for n in before if n not in known]
    found = ask(url, [("eth_getBlockByNumber", [hex(n), False]) for n in missing])
    for n, one in zip(missing, found):
        known[n] = "0x" + encode(header(one)).hex()
    witness = {"headers": [known[n] for n in before], "codes": sorted(codes - {"0x"}), "state": sorted(nodes)}
    with open(f"{folder}/{at}.json", "w") as file:
        json.dump({"block": "0x" + encode_block(block, raw).hex(), "witness": witness}, file)
    print(f"{at}: {len(wanted)} accounts, {len(nodes)} nodes, {len(codes)} codes", flush=True)


def main():
    if len(sys.argv) not in (4, 5, 6):
        sys.exit(__doc__)
    url, folder, count = sys.argv[1], sys.argv[2], int(sys.argv[3])
    os.makedirs(folder, exist_ok=True)
    newest = int(ask(url, [("eth_blockNumber", [])])[0], 16)
    first = int(sys.argv[4]) if len(sys.argv) > 4 else newest - 10 - count
    step = int(sys.argv[5]) if len(sys.argv) > 5 else 1
    known = {}
    for at in range(first, first + count * step, step):
        # The last few blocks may still be replaced by others.
        while at > newest - 4:
            time.sleep(10)
            newest = int(ask(url, [("eth_blockNumber", [])])[0], 16)
        save(url, folder, at, known)


main()
