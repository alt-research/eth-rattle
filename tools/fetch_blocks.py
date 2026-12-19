"""Saves new blocks of mainnet with their witnesses, for bin/stateless:

    python3 tools/fetch_blocks.py URL FOLDER COUNT [FIRST]

URL is a node's JSON-RPC server with `debug_getRawBlock` and geth's
`debug_executionWitness`. Nodes keep the state for about the last 100 blocks, so
it starts 90 blocks back, or at block FIRST, and then follows the chain. Each file is FOLDER/N.json,
of several megabytes. Nothing in them has to be trusted (see bin/stateless).
"""

import json
import os
import subprocess
import sys
import time

MOST = "200000000"


def ask(url, method, params):
    """The result, or None if there is none after a few tries."""
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params})
    # curl, since the Python that macOS comes with is too old for some servers.
    command = ["curl", "-sS", "--compressed", "--max-time", "90", "--max-filesize", MOST]
    command += ["-A", "json-rpc-client/1.0", "-H", "content-type: application/json"]
    command += ["--data-binary", "@-", "--url", url]
    for pause in (2, 5, 15, 40, 90):
        answer = subprocess.run(command, input=body.encode(), capture_output=True)
        problem = answer.stderr.decode(errors="replace").strip()
        try:
            found = json.loads(answer.stdout)
            if found.get("result") is not None:
                return found["result"]
            problem = found.get("error")
        except ValueError:
            problem = problem or "the answer isn't JSON"
        print(f"{method} {params}: {str(problem)[:150]}", file=sys.stderr)
        time.sleep(pause)
    return None


def newest(url):
    number = ask(url, "eth_blockNumber", [])
    if number is None:
        sys.exit("the server doesn't answer")
    return int(number, 16)


def main():
    if len(sys.argv) not in (4, 5):
        sys.exit(__doc__)
    url, folder, count = sys.argv[1], sys.argv[2], int(sys.argv[3])
    os.makedirs(folder, exist_ok=True)
    last = newest(url)
    number = int(sys.argv[4]) if len(sys.argv) == 5 else last - 90
    saved = 0
    while saved < count:
        # The last few blocks may still be replaced by others.
        while number > last - 4:
            time.sleep(6)
            last = newest(url)
        block = ask(url, "debug_getRawBlock", [hex(number)])
        witness = ask(url, "debug_executionWitness", [hex(number)])
        if block is None or witness is None:
            sys.exit(f"the server doesn't give block {number}")
        with open(f"{folder}/{number}.json", "w") as file:
            json.dump({"block": block, "witness": witness}, file)
        saved += 1
        number += 1
        time.sleep(1)


main()
