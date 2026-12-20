"""Has the client make a block on each new head of a running chain, as a consensus client
would for a validator, and gives it back to the client to be checked:

    python3 tools/own_blocks.py ENGINE RPC JWT_FILE ROUNDS SLOT_SECONDS

ENGINE and RPC are the client's addresses for the consensus client and for users. It has to
be at the head of the chain already, next to a real consensus client, and the chain has to
have Amsterdam. Nobody proposes the blocks: they stay in the client.
"""

import base64
import hashlib
import hmac
import json
import sys
import time
import urllib.request

ZERO = "0x" + "00" * 32
BEACON_ROOT = "0x" + "ab" * 32


def base64url(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=")


def token(secret):
    text = base64url(b'{"alg":"HS256","typ":"JWT"}') + b"."
    text += base64url(json.dumps({"iat": int(time.time())}).encode())
    return (text + b"." + base64url(hmac.new(secret, text, hashlib.sha256).digest())).decode()


def call(address, method, *parameters, secret=None):
    """Returns the result, and how many milliseconds it took."""
    headers = {"Content-Type": "application/json"}
    if secret:
        headers["Authorization"] = "Bearer " + token(secret)
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": parameters})
    request = urllib.request.Request(address, body.encode(), headers)
    start = time.time()
    with urllib.request.urlopen(request, timeout=30) as answer:
        found = json.load(answer)
    if "error" in found:
        raise RuntimeError(f"{method}: {found['error']}")
    return found["result"], 1000 * (time.time() - start)


def failed_builds(rpc):
    """How often the client couldn't make a block, or nothing if it doesn't say so. It gives an
    older or an empty block then, which is valid too."""
    with urllib.request.urlopen(rpc + "/metrics", timeout=30) as answer:
        for line in answer.read().decode().splitlines():
            if line.startswith("eth_rattle_failed_builds_total "):
                return int(line.split()[1])
    return None


def next_head(rpc, last):
    while True:
        head = call(rpc, "eth_getBlockByNumber", "latest", False)[0]
        if head["hash"] != last:
            return head
        time.sleep(0.1)


def make(engine, rpc, secret, head, slot):
    """Has the block after a head made. Returns it, and how long fetching and checking it took."""
    final = []
    for name in ("safe", "finalized"):
        block = call(rpc, "eth_getBlockByNumber", name, False)[0] or {}
        final.append(block.get("hash", ZERO))
    start = int(head["timestamp"], 16) + slot
    state = {
        "headBlockHash": head["hash"],
        "safeBlockHash": final[0],
        "finalizedBlockHash": final[1],
    }
    wanted = {
        "timestamp": hex(start),
        "prevRandao": "0x" + "12" * 32,
        "suggestedFeeRecipient": "0x" + "fe" * 20,
        "withdrawals": [],
        "parentBeaconBlockRoot": BEACON_ROOT,
        "slotNumber": hex(int(head["slotNumber"], 16) + 1),
        "targetGasLimit": head["gasLimit"],
    }
    chosen = call(engine, "engine_forkchoiceUpdatedV4", state, wanted, secret=secret)[0]
    # A consensus client fetches the block when its slot starts.
    time.sleep(max(0, start - time.time()))
    made, time_to_fetch = call(engine, "engine_getPayloadV6", chosen["payloadId"], secret=secret)
    payload = made["executionPayload"]
    blobs = []
    for commitment in made["blobsBundle"]["commitments"]:
        digest = hashlib.sha256(bytes.fromhex(commitment[2:])).hexdigest()
        blobs.append("0x01" + digest[2:])
    requests = made["executionRequests"]
    status, time_to_check = call(
        engine, "engine_newPayloadV5", payload, blobs, BEACON_ROOT, requests, secret=secret
    )
    if status["status"] != "VALID":
        sys.exit(f"block {payload['blockHash']} isn't valid: {status}")
    return payload, time_to_fetch, time_to_check


def main():
    if len(sys.argv) != 6:
        sys.exit(__doc__)
    engine, rpc, file, rounds, slot = sys.argv[1:]
    with open(file) as text:
        secret = bytes.fromhex(text.read().strip().removeprefix("0x"))
    failed = failed_builds(rpc)
    last = next_head(rpc, None)["hash"]
    payload, times, gas = None, [], [0, 0]
    for _ in range(int(rounds)):
        head = next_head(rpc, last)
        if payload and head["parentHash"] == last:
            ours, theirs = int(payload["gasUsed"], 16), int(head["gasUsed"], 16)
            gas = [gas[0] + ours, gas[1] + theirs]
            print(
                f"ours: {len(payload['transactions'])} transactions, {ours} gas; "
                f"the network's: {len(head['transactions'])}, {theirs}; "
                f"fetched in {times[-1]:.0f} ms, checked in {time_to_check:.0f} ms",
                flush=True,
            )
        last = head["hash"]
        payload, time_to_fetch, time_to_check = make(engine, rpc, secret, head, int(slot))
        times.append(time_to_fetch)
    times.sort()
    print(
        f"{len(times)} blocks, all valid, fetched in {times[len(times) // 2]:.0f} ms in the "
        f"middle and {times[-1]:.0f} ms at most; {gas[0]} gas, and the network's {gas[1]}"
    )
    if failed_builds(rpc) != failed:
        sys.exit(f"it failed to make a block {failed_builds(rpc) - failed} times: see its log")


main()
