"""Makes altered copies of a file for bin/stateless, which has to refuse all of
them:

    python3 tools/alter_block.py FILE FOLDER

The block has to be from Prague or later, with two transactions and a withdrawal
at least.
"""

import json
import os
import sys


def decode(raw, at=0):
    """The RLP item at `at`, and where the next one starts."""
    first = raw[at]
    if first < 0x80:
        return raw[at : at + 1], at + 1
    is_list = first >= 0xC0
    size = first - (0xC0 if is_list else 0x80)
    start = at + 1
    if size > 55:
        start += size - 55
        size = int.from_bytes(raw[at + 1 : start], "big")
    end = start + size
    if not is_list:
        return raw[start:end], end
    items = []
    while start < end:
        item, start = decode(raw, start)
        items.append(item)
    return items, end


def encode(item):
    if isinstance(item, bytes) and len(item) == 1 and item[0] < 0x80:
        return item
    is_list = isinstance(item, list)
    payload = b"".join(map(encode, item)) if is_list else item
    base = 0xC0 if is_list else 0x80
    if len(payload) < 56:
        return bytes([base + len(payload)]) + payload
    size = len(payload).to_bytes((len(payload).bit_length() + 7) // 8, "big")
    return bytes([base + 55 + len(size)]) + size + payload


def flipped(field):
    return bytes([field[0] ^ 1]) + field[1:]


def raised(amount):
    def change(field):
        value = int.from_bytes(field, "big") + amount
        return value.to_bytes((value.bit_length() + 7) // 8, "big")

    return change


def in_header(index, change):
    def alter(block, witness):
        block[0][index] = change(block[0][index])

    return alter


def drop_transaction(block, witness):
    block[1].pop()


def swap_transactions(block, witness):
    block[1][0], block[1][1] = block[1][1], block[1][0]


def raise_withdrawal(block, witness):
    block[3][0][3] = raised(1)(block[3][0][3])


def drop_nodes(block, witness):
    # The nodes are in no particular order, and nearly all of them are needed, so
    # this drops some that are.
    witness["state"] = [x for i, x in enumerate(witness["state"]) if i % 3 != 0]


def change_node(block, witness):
    changed = []
    for index, node in enumerate(witness["state"]):
        if index % 3 == 0:
            node = node[:-1] + ("0" if node[-1] != "0" else "1")
        changed.append(node)
    witness["state"] = changed


def drop_codes(block, witness):
    witness["codes"] = []


KINDS = {
    "parent": in_header(0, flipped),
    "coinbase": in_header(2, flipped),
    "state_root": in_header(3, flipped),
    "transactions_root": in_header(4, flipped),
    "receipts_root": in_header(5, flipped),
    "logs_bloom": in_header(6, flipped),
    "gas_used": in_header(10, raised(1)),
    "base_fee": in_header(15, raised(1)),
    "excess_blob_gas": in_header(18, raised(131072)),
    "beacon_root": in_header(19, flipped),
    "requests_hash": in_header(20, flipped),
    "transaction_dropped": drop_transaction,
    "transactions_swapped": swap_transactions,
    "withdrawal_raised": raise_withdrawal,
    "nodes_dropped": drop_nodes,
    "nodes_changed": change_node,
    "codes_dropped": drop_codes,
}


def main():
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    os.makedirs(sys.argv[2], exist_ok=True)
    with open(sys.argv[1]) as file:
        text = file.read()
    for kind, alter in KINDS.items():
        saved = json.loads(text)
        raw = bytes.fromhex(saved["block"][2:])
        block, _ = decode(raw)
        assert encode(block) == raw
        alter(block, saved["witness"])
        saved["block"] = "0x" + encode(block).hex()
        with open(f"{sys.argv[2]}/{kind}.json", "w") as file:
            json.dump(saved, file)


main()
