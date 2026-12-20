"""Asks other clients, in Docker, about the blocks of random_blocks:

    python3 judge.py FOLDER [--alone COUNT] [NAME=IMAGE ...]

Each block goes to all of them with engine_newPayload. With --alone, each of the first COUNT
transactions that had no place in its block also goes into a block of its own, which the
clients have to make. So a transaction that this client refuses wrongly shows too. "ours" has
to be among the names then, since some of them only came too late for their block.

Those that don't agree are in FOLDER/different.json.
"""

import argparse
import base64
import collections
import concurrent.futures
import hashlib
import hmac
import http.client
import json
import os
import subprocess
import time

IMAGES = {
    "ours": "eth-rattle:local",
    "reth": "ethpandaops/reth:hegota-devnet-1",
    "ethrex": "ethpandaops/ethrex:hegota-devnet-1",
    "nethermind": "ethpandaops/nethermind:hegota-devnet-1",
}
OPTIONS = {
    "ours": "--genesis /c/genesis.json --data /data --jwt /c/jwt --engine 0.0.0.0:8551"
    " --rpc 0.0.0.0:8545 --hosts any --testing on",
    "reth": "node --chain=/c/genesis.json --datadir=/data --authrpc.jwtsecret=/c/jwt"
    " --authrpc.addr=0.0.0.0 --http --http.addr=0.0.0.0 --http.api=eth,testing"
    " --disable-discovery --builder.gaslimit=200000000",
    "ethrex": "--network=/c/genesis.json --datadir=/data --authrpc.jwtsecret=/c/jwt"
    " --authrpc.addr=0.0.0.0 --http.addr=0.0.0.0 --http.api=eth,testing --syncmode=full"
    " --builder.gas-limit=200000000",
    "nethermind": "--config=none --Init.ChainSpecPath=/c/genesis.json --datadir=/data"
    " --JsonRpc.JwtSecretFile=/c/jwt --JsonRpc.EngineHost=0.0.0.0 --JsonRpc.EnginePort=8551"
    " --JsonRpc.Enabled=true --JsonRpc.Host=0.0.0.0 --JsonRpc.EnabledModules=eth,testing"
    " --Blocks.TargetBlockGasLimit=200000000",
}
# Only for these containers, which nobody else can reach
SECRET = bytes([0x11] * 32)


def docker(*words):
    return subprocess.run(["docker", *words], capture_output=True, text=True)


def token():
    def encode(data):
        return base64.urlsafe_b64encode(data).rstrip(b"=")

    text = encode(b'{"alg":"HS256","typ":"JWT"}') + b"."
    text += encode(json.dumps({"iat": int(time.time())}).encode())
    return (text + b"." + encode(hmac.new(SECRET, text, hashlib.sha256).digest())).decode()


class Client:
    def __init__(self, name, image, folder):
        self.name = name
        self.container = f"judge-{name}-{os.getpid()}"
        self.links = {}
        words = ["run", "-d", "--name", self.container, "-v", f"{folder}:/c:ro"]
        if name == "ours":
            words += ["--entrypoint", "/usr/local/bin/client"]
        done = docker(*words, image, *OPTIONS[name].split())
        if done.returncode:
            raise SystemExit(f"{name}: {done.stderr}")

    def call(self, port, method, *parameters):
        """The result, or an object with an error."""
        body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": parameters})
        headers = {"Content-Type": "application/json", "Authorization": "Bearer " + token()}
        # A client may have closed the connection since the last call.
        for _ in range(2):
            link = self.links.get(port) or http.client.HTTPConnection(self.ip, port, timeout=60)
            self.links[port] = link
            try:
                link.request("POST", "/", body, headers)
                answer = json.loads(link.getresponse().read())
                return answer.get("result") or {"error": answer.get("error")}
            except (OSError, ValueError, http.client.HTTPException) as error:
                del self.links[port]
                problem = {"error": repr(error)}
        return problem

    def wait(self, genesis):
        """Waits until it answers, and checks that it starts with the same block."""
        for _ in range(120):
            found = json.loads(docker("inspect", self.container).stdout)[0]
            self.ip = next(iter(found["NetworkSettings"]["Networks"].values()))["IPAddress"]
            first = self.call(8545, "eth_getBlockByNumber", "0x0", False)
            if "hash" in first:
                break
            time.sleep(1)
        else:
            raise SystemExit(f"{self.name} doesn't start: {docker('logs', self.container)}")
        if first["hash"] != genesis:
            raise SystemExit(f"{self.name} has another first block: {first}")
        state = dict.fromkeys(("headBlockHash", "safeBlockHash", "finalizedBlockHash"), genesis)
        self.call(8551, "engine_forkchoiceUpdatedV3", state, None)

    def judge(self, block):
        """Nothing if the block is valid, and else the reason."""
        answer = self.call(
            8551, "engine_newPayloadV5", block["payload"], [], block["beaconRoot"], block["requests"]
        )
        if answer.get("status") == "VALID":
            return None
        return str(answer.get("validationError") or answer)

    def make(self, block, transaction):
        """Nothing if a block with only this transaction can be made, and else the reason."""
        payload = block["payload"]
        wanted = {
            "timestamp": payload["timestamp"],
            "prevRandao": payload["prevRandao"],
            "suggestedFeeRecipient": payload["feeRecipient"],
            "withdrawals": [],
            "parentBeaconBlockRoot": block["beaconRoot"],
            "slotNumber": payload["slotNumber"],
            "targetGasLimit": payload["gasLimit"],
        }
        parent = payload["parentHash"]
        answer = self.call(8545, "testing_buildBlockV1", parent, wanted, [transaction], "0x")
        if answer.get("executionPayload", {}).get("transactions"):
            return None
        return str(answer.get("error", "left out"))


def ask(clients, questions, put):
    """Puts each question to all clients at once. Gives those where they don't agree."""
    agreed = collections.Counter()
    different = []
    with concurrent.futures.ThreadPoolExecutor(len(clients)) as pool:
        for question in questions:
            answers = list(pool.map(lambda client: put(client, *question), clients))
            refusals = {c.name: a[:600] for c, a in zip(clients, answers) if a is not None}
            if not refusals:
                agreed["valid"] += 1
            elif len(refusals) == len(clients):
                agreed["refused"] += 1
            else:
                different.append({"question": question, "refusals": refusals})
    return agreed, different


def show(what, agreed, different):
    print(f"{what}: all say valid {agreed['valid']}, all refuse {agreed['refused']},"
          f" different {len(different)}")
    kinds = collections.Counter(", ".join(sorted(one["refusals"])) for one in different)
    for names, count in kinds.most_common():
        print(f"  {count} refused only by {names}")
    reasons = collections.Counter()
    for one in different:
        for name, reason in one["refusals"].items():
            reasons[name, reason[-90:]] += 1
    for (name, reason), count in reasons.most_common(8):
        print(f"    {count} {name}: {reason}")


def main():
    words = argparse.ArgumentParser()
    words.add_argument("folder", type=os.path.abspath)
    words.add_argument("--alone", type=int, default=0)
    words.add_argument("images", nargs="*", metavar="NAME=IMAGE")
    words = words.parse_intermixed_args()
    images = dict(one.partition("=")[::2] for one in words.images) or IMAGES
    with open(f"{words.folder}/jwt", "w") as file:
        file.write(SECRET.hex())
    with open(f"{words.folder}/blocks.jsonl") as file:
        blocks = [json.loads(line) for line in file]
    clients = []
    try:
        for name, image in images.items():
            clients.append(Client(name, image or IMAGES[name], words.folder))
        for client in clients:
            client.wait(blocks[0]["payload"]["parentHash"])
        agreed, different = ask(clients, ((block,) for block in blocks), Client.judge)
        show("blocks", agreed, different)
        alone = [(block, raw) for block in blocks for raw in block["refused"]][:words.alone]
        if alone:
            agreed, others = ask(clients, alone, Client.make)
            show("transactions alone", agreed, others)
            different += others
    finally:
        for client in clients:
            docker("rm", "-f", client.container)
    with open(f"{words.folder}/different.json", "w") as file:
        json.dump(different, file, indent=1)
    raise SystemExit(1 if different else 0)


main()
