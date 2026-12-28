"""Hands blocks of a running chain to bin/client, as a consensus client would:

    python3 tools/feed_payloads.py --jwt FILE --beacon URL --first SLOT [--last SLOT]
    python3 tools/feed_payloads.py --jwt FILE --folder FOLDER --first SLOT --last SLOT

The blocks come from a consensus client's API or from a folder with its answers,
as SLOT.json or SLOT.json.gz. They have to be from Amsterdam or later. Without a
last slot, this goes on with each new block. If the client lacks blocks before the
first one, this waits until it has got them from other nodes.

This checks no signatures and no votes: the client gets whatever the source says.
So it is only for tests, and to catch up before a consensus client takes over.
"""

import argparse
import base64
import gzip
import hashlib
import hmac
import http.client
import json
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

SECONDS_PER_SLOT = 12
NO_BLOCK = "0x" + 64 * "0"


def rlp_items(raw):
    """The items of an RLP list, each as whether it is a list and its payload."""

    def head(at):
        first = raw[at]
        if first < 0x80:
            return False, at, 1
        is_list = first >= 0xC0
        size = first - (0xC0 if is_list else 0x80)
        start = at + 1
        if size > 55:
            start += size - 55
            size = int.from_bytes(raw[at + 1 : start], "big")
        return is_list, start, size

    _, at, size = head(0)
    end = at + size
    items = []
    while at < end:
        is_list, start, size = head(at)
        items.append((is_list, raw[start : start + size], raw[at : start + size]))
        at = start + size
    return items


def blob_hashes(transactions):
    out = []
    for text in transactions:
        raw = bytes.fromhex(text[2:])
        if raw[0] == 3:
            listed = rlp_items(raw[1:])[10]
        elif raw[0] == 6:
            listed = rlp_items(raw[1:])[-1]
        else:
            continue
        out += ["0x" + payload.hex() for _, payload, _ in rlp_items(listed[2])]
    return out


def request_bytes(request):
    """The fields of a request to the consensus layer, one after another."""
    out = b""
    for value in request.values():
        if value.startswith("0x"):
            out += bytes.fromhex(value[2:])
        else:
            out += int(value).to_bytes(8, "little")
    return out


def parameters(envelope):
    """The parameters of engine_newPayloadV5."""
    message = envelope["data"]["message"]
    old = message["payload"]
    number = lambda value: hex(int(value))
    payload = {
        "parentHash": old["parent_hash"],
        "feeRecipient": old["fee_recipient"],
        "stateRoot": old["state_root"],
        "receiptsRoot": old["receipts_root"],
        "logsBloom": old["logs_bloom"],
        "prevRandao": old["prev_randao"],
        "blockNumber": number(old["block_number"]),
        "gasLimit": number(old["gas_limit"]),
        "gasUsed": number(old["gas_used"]),
        "timestamp": number(old["timestamp"]),
        "extraData": old["extra_data"],
        "baseFeePerGas": number(old["base_fee_per_gas"]),
        "blockHash": old["block_hash"],
        "transactions": old["transactions"],
        "withdrawals": [
            {
                "index": number(item["index"]),
                "validatorIndex": number(item["validator_index"]),
                "address": item["address"],
                "amount": number(item["amount"]),
            }
            for item in old["withdrawals"]
        ],
        "blobGasUsed": number(old["blob_gas_used"]),
        "excessBlobGas": number(old["excess_blob_gas"]),
        "blockAccessList": old["block_access_list"],
        "slotNumber": number(old["slot_number"]),
    }
    requests = []
    for kind, items in enumerate(message["execution_requests"].values()):
        if items:
            data = bytes([kind]) + b"".join(map(request_bytes, items))
            requests.append("0x" + data.hex())
    hashes = blob_hashes(payload["transactions"])
    return [payload, hashes, message["parent_beacon_block_root"], requests]


class Engine:
    """The client's port for the consensus layer."""

    def __init__(self, url, secret):
        self.address = urllib.parse.urlparse(url).netloc
        self.secret = secret
        self.connection = http.client.HTTPConnection(self.address, timeout=600)

    def token(self):
        encode = lambda raw: base64.urlsafe_b64encode(raw).rstrip(b"=")
        claims = json.dumps({"iat": int(time.time())}).encode()
        text = encode(b'{"alg":"HS256","typ":"JWT"}') + b"." + encode(claims)
        code = hmac.new(self.secret, text, hashlib.sha256).digest()
        return (text + b"." + encode(code)).decode()

    def call(self, method, *params):
        body = json.dumps(
            {"jsonrpc": "2.0", "id": 1, "method": method, "params": params}
        )
        headers = {
            "Content-Type": "application/json",
            "Authorization": "Bearer " + self.token(),
        }
        for attempt in range(2):
            try:
                self.connection.request("POST", "/", body, headers)
                answer = json.loads(self.connection.getresponse().read())
                break
            except (ConnectionError, http.client.HTTPException):
                # The connection may have been idle for too long.
                self.connection.close()
                if attempt == 1:
                    raise
        if "error" in answer:
            raise RuntimeError(f"{method}: {answer['error']}")
        return answer["result"]


def from_folder(folder, slot):
    path = os.path.join(folder, f"{slot}.json")
    if os.path.exists(path):
        with open(path, "rb") as file:
            return file.read() or None
    if os.path.exists(path + ".gz"):
        with gzip.open(path + ".gz") as file:
            return file.read() or None
    return None


def fetch(url):
    """The answer to a request, or nothing if there is no such thing.

    Behind one address there can be many nodes, and one of them may lack what others
    have. So this asks three times before it believes that.
    """
    headers = {
        "User-Agent": "json-client/1.0",
        "Accept": "application/json",
        "Accept-Encoding": "gzip",
    }
    for attempt in range(6):
        try:
            request = urllib.request.Request(url, headers=headers)
            with urllib.request.urlopen(request, timeout=60) as answer:
                raw = answer.read()
                is_packed = answer.headers.get("Content-Encoding") == "gzip"
                return gzip.decompress(raw) if is_packed else raw
        except urllib.error.HTTPError as error:
            if error.code == 404:
                if attempt == 2:
                    return None
                time.sleep(0.2)
                continue
        except OSError:
            pass
        time.sleep(3 * (attempt + 1))
    sys.exit(f"no answer from {url}")


def head_slot(beacon):
    head = json.loads(fetch(f"{beacon}/eth/v1/beacon/headers/head"))
    return int(head["data"]["header"]["message"]["slot"])


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--jwt", required=True)
    parser.add_argument("--engine", default="http://127.0.0.1:8551")
    parser.add_argument("--beacon")
    parser.add_argument("--folder")
    parser.add_argument("--first", type=int, required=True)
    parser.add_argument("--last", type=int)
    parser.add_argument("--keep", help="a folder for the fetched answers")
    options = parser.parse_args()
    if bool(options.beacon) == bool(options.folder):
        parser.error("either --beacon or --folder is needed")
    if options.folder and options.last is None:
        parser.error("--folder needs --last")
    with open(options.jwt) as file:
        secret = bytes.fromhex(file.read().strip().removeprefix("0x"))
    engine = Engine(options.engine, secret)
    beacon = (options.beacon or "").rstrip("/")

    recent = []
    count = gas = 0
    newest = head_slot(beacon) if beacon else None
    start = time.time()
    slot = options.first
    while options.last is None or slot <= options.last:
        if options.folder:
            raw = from_folder(options.folder, slot)
        else:
            # A block's envelope comes out during its slot.
            while slot >= newest:
                time.sleep(SECONDS_PER_SLOT / 4)
                newest = head_slot(beacon)
            path = "eth/v1/beacon/execution_payload_envelopes"
            raw = fetch(f"{beacon}/{path}/{slot}")
            if raw and options.keep:
                with gzip.open(f"{options.keep}/{slot}.json.gz", "wb") as file:
                    file.write(raw)
        if raw is None:
            slot += 1
            continue
        params = parameters(json.loads(raw))
        block_hash = params[0]["blockHash"]
        # A block can take the place of others, which can't be safe any more.
        parent = params[0]["parentHash"]
        while recent and recent[-1] != parent:
            recent.pop()
        recent.append(block_hash)
        recent = recent[-97:]
        # The consensus layer would say which blocks are safe and finalized.
        choice = {
            "headBlockHash": block_hash,
            "safeBlockHash": recent[-65] if len(recent) > 64 else NO_BLOCK,
            "finalizedBlockHash": recent[-97] if len(recent) > 96 else NO_BLOCK,
        }
        is_told = False
        while True:
            answer = engine.call("engine_newPayloadV5", *params)
            if answer["status"] in ("VALID", "SYNCING"):
                answer = engine.call("engine_forkchoiceUpdatedV4", choice, None)
                answer = answer["payloadStatus"]
            if answer["status"] == "VALID":
                break
            if answer["status"] != "SYNCING":
                sys.exit(f"slot {slot}, block {block_hash}: {answer}")
            if not is_told:
                print(f"slot {slot}: the client lacks blocks before this", flush=True)
                is_told = True
            time.sleep(2)
        count += 1
        gas += int(params[0]["gasUsed"], 16)
        if count % 500 == 0 or options.last is None and newest - slot < 3:
            seconds = time.time() - start
            print(f"slot {slot}: {count} blocks in {seconds:.0f} s", flush=True)
        slot += 1
    print(f"{count} blocks with {gas} gas are valid, up to slot {slot - 1}")


if __name__ == "__main__":
    main()
