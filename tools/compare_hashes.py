"""Compares the blocks that bin/stateless calls valid with those of a node:

    stateless blocks/*.json | python3 tools/compare_hashes.py URL

A made-up block on a made-up parent can be valid too, so this is what shows that the
blocks are in the real chain. Use another node than the one that they came from.
"""

import json
import subprocess
import sys
import time


def hash_of(url, number):
    """The hash that the node has for a block."""
    call = {"method": "eth_getBlockByNumber", "params": [hex(number), False]}
    body = json.dumps({"jsonrpc": "2.0", "id": 1, **call})
    # curl, since the Python that macOS comes with is too old for some servers.
    command = ["curl", "-sS", "--compressed", "--max-time", "30"]
    command += ["-A", "json-rpc-client/1.0", "-H", "content-type: application/json"]
    command += ["--data-binary", "@-", "--url", url]
    for pause in (2, 5, 15):
        answer = subprocess.run(command, input=body.encode(), capture_output=True)
        try:
            found = json.loads(answer.stdout).get("result")
            if found:
                return found["hash"]
        except ValueError:
            problem = answer.stderr.decode(errors="replace").strip()
            print(f"block {number}: {problem}", file=sys.stderr)
        time.sleep(pause)
    return None


def main():
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    same, problems = 0, 0
    for line in sys.stdin:
        words = line.split()
        if words[2:4] != ["is", "valid,"]:
            print(line, end="")
            problems += 1
            continue
        number, mine = int(words[0]), words[1]
        theirs = hash_of(sys.argv[1], number)
        if theirs == mine:
            same += 1
        else:
            print(f"{number}: {mine} here, but {theirs} there")
            problems += 1
        time.sleep(0.2)
    print(f"{same} blocks are valid and have the same hash there, {problems} don't")
    sys.exit(1 if problems or not same else 0)


main()
