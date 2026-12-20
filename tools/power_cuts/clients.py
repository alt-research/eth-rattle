"""Clients that take blocks until their disk is gone, and a check of what is left on it.
`cut.sh` calls this.

    python3 clients.py run CLIENT CHAIN FOLDER COUNT SEED
    python3 clients.py check CLIENT CHAIN FOLDER SAID

CHAIN is the folder `cmd/devp2p/internal/ethtest/testdata` of go-ethereum, with a chain of 600
blocks. `run` starts COUNT clients at a time, which take it at different speeds, and starts new
ones after that. It prints what each of them says is saved. `check` starts a client in each
folder again, compares with the lines in the file SAID, and gives it all blocks once more.
"""

import base64
import hashlib
import hmac
import json
import os
import random
import subprocess
import sys
import threading
import time
import urllib.request

# Systems take ports above 32767 for connections, and these are below.
FIRST_PORT = 21000


def base64url(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=")


def token(secret):
    text = base64url(b'{"alg":"HS256","typ":"JWT"}') + b"."
    text += base64url(json.dumps({"iat": int(time.time())}).encode())
    return (text + b"." + base64url(hmac.new(secret, text, hashlib.sha256).digest())).decode()


class Chain:
    def __init__(self, folder):
        self.genesis = f"{folder}/genesis.json"
        with open(f"{folder}/newpayload.json") as file:
            self.payloads = json.load(file)[1:]
        with open(f"{folder}/headfcu.json") as file:
            self.choose = json.load(file)["method"]
        self.hashes = [None] + [one["params"][0]["blockHash"] for one in self.payloads]


class Client:
    def __init__(self, program, chain, folder, place):
        self.program, self.chain, self.folder = program, chain, folder
        self.listen, self.engine, self.rpc = (FIRST_PORT + 3 * place + i for i in range(3))
        self.process = None

    def start(self):
        os.makedirs(self.folder, exist_ok=True)
        addresses = [("--engine", self.engine), ("--rpc", self.rpc), ("--listen", self.listen)]
        options = ["--genesis", self.chain.genesis, "--data", self.folder]
        for name, port in addresses:
            options += [name, f"127.0.0.1:{port}"]
        with open(self.folder + ".log", "a") as log:
            self.process = subprocess.Popen([self.program] + options, stdout=log, stderr=log)
        for _ in range(400):
            if self.process.poll() is not None:
                return False
            try:
                self.ask("eth_chainId", [])
                return True
            except OSError:
                time.sleep(0.05)
        return False

    def end(self):
        self.process.kill()
        self.process.wait()

    def ask(self, method, params, is_engine=False):
        headers = {"Content-Type": "application/json"}
        if is_engine:
            with open(self.folder + "/jwt.hex") as file:
                secret = bytes.fromhex(file.read().strip().removeprefix("0x"))
            headers["Authorization"] = "Bearer " + token(secret)
        body = {"jsonrpc": "2.0", "id": 1, "method": method, "params": params}
        url = f"http://127.0.0.1:{self.engine if is_engine else self.rpc}"
        request = urllib.request.Request(url, json.dumps(body).encode(), headers)
        answer = json.loads(urllib.request.urlopen(request, timeout=30).read())
        return answer.get("result") or {"error": answer.get("error")}

    def numbers(self):
        """The newest block whose state is saved, and the newest block."""
        url = f"http://127.0.0.1:{self.rpc}/metrics"
        lines = urllib.request.urlopen(url, timeout=30).read().decode().split("\n")
        values = dict(line.split() for line in lines if line and line[0] != "#")
        return int(values["eth_rattle_saved_block"]), int(values["eth_rattle_head_block"])

    def take_all(self, every, pause, tell):
        """Gives it all blocks. After so many of them, the newest becomes the head."""
        for number, payload in enumerate(self.chain.payloads, 1):
            answer = self.ask(payload["method"], payload["params"], True)
            if answer.get("status") != "VALID":
                return f"block {number}: {json.dumps(answer)[:150]}"
            if number % every == 0 or number == len(self.chain.payloads):
                names = ("headBlockHash", "safeBlockHash", "finalizedBlockHash")
                state = {name: self.chain.hashes[number] for name in names}
                answer = self.ask(self.chain.choose, [state, None, None], True)
                if (answer.get("payloadStatus") or {}).get("status") != "VALID":
                    return f"head {number}: {json.dumps(answer)[:150]}"
                if tell:
                    saved, head = self.numbers()
                    name = os.path.basename(self.folder)
                    print(f"said {name} saved {saved} head {head}", flush=True)
            time.sleep(pause)
        return None


def run(program, chain, folder, count, seed):
    def one_after_another(place):
        choice = random.Random(seed * 1000 + place)
        turn = 0
        while True:
            client = Client(program, chain, f"{folder}/{place}-{turn}", place)
            if not client.start():
                print(f"wrong {client.folder}: it doesn't start", flush=True)
                return
            every = choice.choice([1, 5, 20, 32])
            pause = choice.choice([0, 0.005, 0.01, 0.02, 0.04])
            problem = client.take_all(every, pause, True)
            if problem:
                print(f"wrong {client.folder}: {problem}", flush=True)
            client.end()
            turn += 1

    os.makedirs(folder)
    for place in range(count):
        threading.Thread(target=one_after_another, args=(place,)).start()


def find_problem(client, before):
    """What is wrong with a client that had said this, and how many blocks it has lost."""
    if not client.start():
        with open(client.folder + ".log", errors="replace") as log:
            return "it doesn't start: " + " | ".join(log.read().split("\n")[-4:]), 0
    saved, head = client.numbers()
    if saved < before[0] or head < before[0]:
        return f"it had said that block {before[0]} is saved, and has {saved} and {head}", 0
    block = client.ask("eth_getBlockByNumber", [hex(head), False])
    if head and block.get("hash") != client.chain.hashes[head]:
        return f"block {head} is another one", 0
    problem = client.take_all(20, 0, False)
    if not problem and client.numbers()[1] != len(client.chain.payloads):
        problem = f"it ends at block {client.numbers()[1]}"
    return problem, max(before[1] - head, 0)


def check(program, chain, folder, said):
    had = {}
    with open(said) as file:
        for line in file:
            words = line.split()
            # The last line may be cut off.
            if len(words) == 6 and words[0] == "said" and line.endswith("\n"):
                had[words[1]] = (int(words[3]), int(words[5]))
            elif words and words[0] == "wrong":
                print(line.strip())
    names = sorted(name for name in os.listdir(folder) if os.path.isdir(f"{folder}/{name}"))
    wrong = 0
    most = 0
    for name in names:
        client = Client(program, chain, f"{folder}/{name}", 0)
        problem, lost = find_problem(client, had.get(name, (0, 0)))
        client.end()
        most = max(most, lost)
        if problem:
            wrong += 1
            print(f"wrong {name}: {problem}", flush=True)
    for name, (saved, _) in had.items():
        if saved and name not in names:
            wrong += 1
            print(f"wrong {name}: it had said that block {saved} is saved, and is gone")
    old = sum(1 for name in names if had.get(name, (0, 0))[0])
    print(f"{len(names)} folders, {old} with a saved state, {wrong} wrong; {most} blocks lost at most")
    sys.exit(1 if wrong else 0)


def main():
    if len(sys.argv) == 7 and sys.argv[1] == "run":
        run(sys.argv[2], Chain(sys.argv[3]), sys.argv[4], int(sys.argv[5]), int(sys.argv[6]))
    elif len(sys.argv) == 6 and sys.argv[1] == "check":
        check(sys.argv[2], Chain(sys.argv[3]), sys.argv[4], sys.argv[5])
    else:
        sys.exit(__doc__)


main()
