"""Capture a pinned window from eth-rattle's user RPC and replay it offline.

Run with --help. Capture writes gzip JSON lines to stdout, so the reader can
run beside the node without storing anything there. Replay needs no endpoint.
"""

import argparse
import gzip
import hashlib
import http.client
import json
import re
import subprocess
import sys
import tempfile
import time
import zlib
from pathlib import Path
from urllib.parse import urlsplit

LIMIT = 200_000_000
SCHEMA = 1
PARTS = ("headers", "codes", "state", "keys")


class Failure(Exception):
    def __init__(self, kind, message):
        super().__init__(message)
        self.kind = kind


def require(condition, kind, message):
    if not condition:
        raise Failure(kind, message)


def compact(value):
    return json.dumps(value, separators=(",", ":"), sort_keys=True).encode()


def data(value, size=None):
    require(isinstance(value, str) and value.startswith("0x") and len(value) % 2 == 0,
            "malformed", "expected hex data")
    require(size is None or len(value) == 2 + 2 * size, "malformed", "wrong data length")
    try:
        raw = bytes.fromhex(value[2:])
    except ValueError as error:
        raise Failure("malformed", "bad hex data") from error
    require(len(raw) * 2 + 2 == len(value), "malformed", "whitespace in hex data")
    return raw


def quantity(value):
    require(isinstance(value, str) and re.fullmatch(r"0x[0-9a-fA-F]+", value),
            "malformed", "expected a hex quantity")
    return int(value, 16)


def rpc_at(url, timeout):
    parsed = urlsplit(url)
    require(parsed.scheme in ("http", "https") and parsed.hostname and not parsed.username,
            "configuration", "expected an HTTP(S) RPC URL without user information")
    connection = http.client.HTTPSConnection if parsed.scheme == "https" else http.client.HTTPConnection
    path = parsed.path or "/"
    if parsed.query:
        path += "?" + parsed.query

    def rpc(method, params):
        client = connection(parsed.hostname, parsed.port, timeout=timeout)
        try:
            body = compact(dict(jsonrpc="2.0", id=1, method=method, params=params))
            client.request("POST", path, body, {"Content-Type": "application/json"})
            reply = client.getresponse()
            require(reply.status == 200, "rpc", f"{method}: HTTP {reply.status}")
            packet = reply.read(LIMIT + 1)
            require(len(packet) <= LIMIT, "rpc", f"{method}: response too large")
            response = json.loads(packet)
        except (OSError, http.client.HTTPException, ValueError, RecursionError) as error:
            raise Failure("rpc", f"{method}: {error}") from error
        finally:
            client.close()
        require(isinstance(response, dict) and response.get("id") == 1, "rpc", "bad RPC response")
        if "error" in response:
            error = response["error"]
            require(isinstance(error, dict), "rpc", "bad RPC error")
            message = str(error.get("message", ""))[:240]
            kind = "unavailable" if error.get("code") in (-32000, -32001, -32002) else "rpc"
            raise Failure(kind, f"{method}: {message}")
        require(response.get("result") is not None, "unavailable", f"{method}: no result")
        return response["result"]

    return rpc


def block_at(rpc, tag):
    block = rpc("eth_getBlockByNumber", [tag, False])
    require(isinstance(block, dict) and isinstance(block.get("transactions"), list),
            "malformed", f"bad block at {tag}")
    result = {"number": quantity(block.get("number")), "gasUsed": quantity(block.get("gasUsed")),
              "transactions": len(block["transactions"])}
    for key in ("hash", "parentHash", "stateRoot", "receiptsRoot"):
        result[key] = "0x" + data(block.get(key), 32).hex()
    if tag.startswith("0x"):
        require(result["number"] == quantity(tag), "chain", f"wrong block at {tag}")
    return result


def fingerprints(witness):
    """Header order matters. Compare the other byte collections with multiplicity."""
    require(isinstance(witness, dict), "malformed", "bad witness")
    result = {}
    for name in PARTS:
        items = witness.get(name)
        require(isinstance(items, list) and (items or name != "headers"),
                "malformed", f"bad witness field {name}")
        blobs = [data(item) for item in items]
        if name != "headers":
            blobs.sort()
        digest = hashlib.sha256()
        for blob in blobs:
            digest.update(len(blob).to_bytes(8, "big"))
            digest.update(blob)
        result[name] = digest.hexdigest()
    return result


def window(rpc, count, end, chain, delay):
    require(count > 0 and delay >= 0, "configuration", "invalid count or delay")
    actual = quantity(rpc("eth_chainId", []))
    require(actual == chain, "chain", f"expected chain {chain}, got {actual}")
    genesis = block_at(rpc, "0x0")
    last = block_at(rpc, end)
    first = last["number"] - count + 1
    require(first > 0, "configuration", "genesis has no execution witness")
    parent = block_at(rpc, hex(first - 1))
    yield {"schema": SCHEMA, "chain": chain, "client": rpc("web3_clientVersion", []),
           "genesis": genesis["hash"], "first": first, "count": count, "end": end,
           "parent": parent, "last": last, "captured": int(time.time())}
    for number in range(first, last["number"] + 1):
        tag = hex(number)
        try:
            block = block_at(rpc, tag)
            require(block["parentHash"] == parent["hash"], "chain", "parent changed")
            raw = rpc("debug_getRawBlock", [block["hash"]])
            data(raw)
            witness = rpc("debug_executionWitness", [tag])
            hashed = rpc("debug_executionWitnessByBlockHash", [block["hash"]])
            expected = fingerprints(hashed)
            del hashed
            got = fingerprints(witness)
            for name in PARTS:
                require(got[name] == expected[name], "witness_mismatch", f"RPCs differ in {name}")
            require(block_at(rpc, tag) == block, "chain", "block changed during export")
            yield {"expected": block, "block": raw, "witness": witness, "by_hash": expected}
            print(f"captured {number} {block['hash']} tx={block['transactions']} "
                  f"nodes={len(witness['state'])}", file=sys.stderr, flush=True)
            parent = block
            if number < last["number"]:
                time.sleep(delay)
        except Failure as error:
            raise Failure(error.kind, f"block {number}: {error}") from error
    require(parent == last and block_at(rpc, hex(last["number"])) == last,
            "chain", "pinned end changed")
    yield {"complete": last["hash"], "count": count}


def capture(args):
    rpc = rpc_at(args.url, args.timeout)
    end = args.end if args.end in ("finalized", "safe", "latest") else hex(int(args.end, 0))
    with gzip.GzipFile(fileobj=sys.stdout.buffer, mode="wb", compresslevel=1, mtime=0) as out:
        for entry in window(rpc, args.count, end, args.chain, args.delay):
            raw = compact(entry)
            require(len(raw) < LIMIT, "malformed", "window record too large")
            out.write(raw)
            out.write(b"\n")
            out.flush()


MAINNET_GENESIS = "0xd4e56740f876aef8c010b86a40d5f56745a118d0906a34e69aec8c0db1cb8fa3"
CHECKED = ("number", "hash", "parentHash", "stateRoot", "receiptsRoot", "gasUsed")


def read_record(stream):
    raw = stream.readline(LIMIT + 1)
    require(raw.endswith(b"\n") and len(raw) <= LIMIT, "archive", "missing or oversized record")
    record = json.loads(raw)
    require(isinstance(record, dict), "archive", "expected an object")
    return record


def runner(program, genesis, folder, timeout):
    command = [str(program.resolve())]
    if genesis:
        command += ["--genesis", str(genesis.resolve())]
    path = folder / "input.json"

    def run(block, witness):
        # No expected answers, database handles or RPC endpoint go to stateless.
        path.write_bytes(compact({"block": block, "witness": witness}))
        try:
            proc = subprocess.run(command + ["--report", str(path)], cwd=folder,
                                  capture_output=True, timeout=timeout)
        except subprocess.TimeoutExpired as error:
            raise Failure("runner", "stateless timed out") from error
        require(proc.returncode in (0, 1), "runner", f"stateless exited {proc.returncode}")
        try:
            result = json.loads(proc.stdout)
        except ValueError as error:
            raise Failure("runner", "expected stateless --report output") from error
        require(isinstance(result, dict) and result.get("status") in
                ("valid", "wrong_parent", "unknown", "invalid", "malformed"),
                "runner", "invalid stateless report")
        require((proc.returncode == 0) == (result["status"] == "valid"),
                "runner", "exit status disagrees with report")
        return result

    return run


def verify(result, expected, parent, meta):
    if result["status"] != "valid":
        raise Failure(result["status"], result.get("message", "stateless refused the input"))
    require(result["chainId"] == meta["chain"] and
            (result["genesis"] or MAINNET_GENESIS) == meta["genesis"], "chain", "wrong genesis or chain")
    require(result["parentStateRoot"] == parent["stateRoot"], "chain", "wrong parent state root")
    for key in CHECKED:
        require(result[key] == expected[key], "result_mismatch", f"{key} differs after replay")


def controls(run, raw, witness, result, previous_headers):
    """Change a copy only. These cases must not make a failing positive pass."""
    index = result["parentNode"]
    nodes = witness["state"]
    require(type(index) is int and 0 <= index < len(nodes), "control", "parent node not in state")
    missing = run(raw, dict(witness, state=nodes[:index] + nodes[index + 1:]))
    require(missing["status"] == "unknown" and result["parentStateRoot"] in missing["message"],
            "control", "missing parent node did not give the expected unknown")
    other = run(raw, dict(witness, headers=previous_headers))
    require(other["status"] == "wrong_parent", "control", "wrong parent was not identified")
    tagged = run(raw, dict(witness, state=nodes + [nodes[index] + "0100000000000000"]))
    require(tagged["status"] == "malformed", "control", "accepted a node with trailing bytes")
    return {"number": result["number"], "removedNode": result["parentStateRoot"],
            "missing": missing["status"], "wrongParent": other["status"], "suffix": tagged["status"]}


def replay_stream(stream, run, args, report):
    meta = read_record(stream)
    require(meta.get("schema") == SCHEMA, "archive", "unsupported capture schema")
    require(meta["chain"] == args.chain, "chain", "unexpected chain id")
    require(meta["count"] == args.count and args.count > 0, "archive", "unexpected window size")
    first, last, parent = meta["first"], meta["last"], meta["parent"]
    require(isinstance(last, dict) and isinstance(parent, dict), "archive", "invalid boundary blocks")
    require(type(first) is int and first > 0 and first == parent["number"] + 1
            and first + args.count - 1 == last["number"], "chain", "inconsistent window boundaries")
    if args.last_hash:
        require(data(args.last_hash, 32) == data(last["hash"], 32), "chain", "wrong pinned end")
    report["source"] = meta
    previous_headers = None
    for height in range(first, first + args.count):
        report["at"] = height
        item = read_record(stream)
        block, raw, witness = item["expected"], item["block"], item["witness"]
        require(type(block["transactions"]) is int and block["transactions"] >= 0,
                "archive", "invalid transaction count")
        require(block["number"] == height and block["parentHash"] == parent["hash"],
                "chain", "missing, reordered or disconnected block")
        data(raw)
        require(fingerprints(witness) == item["by_hash"], "witness_mismatch", "witness fields differ")
        result = run(raw, witness)
        verify(result, block, parent, meta)
        if args.reverse:
            reverse = dict(witness, state=witness["state"][::-1], codes=witness["codes"][::-1])
            verify(run(raw, reverse), block, parent, meta)
            report["reordered"] += 1
        if args.controls and previous_headers and result["parentNode"] is not None and not report["controls"]:
            report["controls"] = controls(run, raw, witness, result, previous_headers)
        counts = {name: len(witness[name]) for name in PARTS}
        row = dict(block, counts=counts, witnessSha256=hashlib.sha256(compact(item["by_hash"])).hexdigest())
        report["blocks"].append(row)
        report["passed"] += 1
        report["transactions"] += block["transactions"]
        report["stateNodes"] += counts["state"]
        previous_headers = witness["headers"]
        parent = block
        print(f"verified {height} {block['hash']}", file=sys.stderr, flush=True)
    footer = read_record(stream)
    require(parent == last and footer == {"complete": last["hash"], "count": args.count},
            "archive", "capture did not finish at the pinned end")
    require(not stream.read(1), "archive", "unexpected records after end")
    require(not args.controls or report["controls"], "control", "no suitable block for controls")
    del report["at"]


def replay(args):
    report = dict(schema=SCHEMA, ok=False, passed=0, transactions=0, stateNodes=0,
                  reordered=0, controls=None, blocks=[])
    try:
        report["statelessSha256"] = hashlib.sha256(args.stateless.read_bytes()).hexdigest()
        if args.genesis:
            report["genesisSha256"] = hashlib.sha256(args.genesis.read_bytes()).hexdigest()
        with tempfile.TemporaryDirectory(prefix="witness-") as folder, gzip.open(args.archive, "rb") as stream:
            run = runner(args.stateless, args.genesis, Path(folder), args.timeout)
            replay_stream(stream, run, args, report)
        report["ok"] = True
    except Failure as error:
        report["error"] = {"kind": error.kind, "message": str(error)}
    except (OSError, EOFError, ValueError, KeyError, TypeError, OverflowError, RecursionError, zlib.error) as error:
        report["error"] = {"kind": "input", "message": str(error)}
    json.dump(report, sys.stdout, indent=2)
    print()
    return 0 if report["ok"] else 1


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    source = commands.add_parser("capture", help="stream compressed records to stdout")
    source.add_argument("url")
    source.add_argument("--count", type=int, default=64)
    source.add_argument("--chain", type=int, default=1)
    source.add_argument("--end", default="finalized", help="finalized, safe, latest or block number")
    source.add_argument("--delay", type=float, default=1.0, help="seconds between blocks")
    source.add_argument("--timeout", type=float, default=90.0)
    source.set_defaults(run=capture)
    check = commands.add_parser("replay", help="check a captured window and report JSON to stdout")
    check.add_argument("archive", type=Path)
    check.add_argument("--stateless", required=True, type=Path)
    check.add_argument("--genesis", type=Path, help="omit to use the built-in mainnet config")
    check.add_argument("--chain", type=int, default=1)
    check.add_argument("--count", type=int, default=64)
    check.add_argument("--last-hash", help="independently supplied hash of the last block")
    check.add_argument("--timeout", type=float, default=90.0)
    check.add_argument("--reverse", action="store_true", help="also replay every block with reversed node and code order")
    check.add_argument("--controls", action="store_true", help="require three negative controls on one block")
    check.set_defaults(run=replay)
    args = parser.parse_args()
    try:
        return args.run(args) or 0
    except Failure as error:
        print(f"{error.kind}: {error}", file=sys.stderr)
        return 1
    except (OSError, ValueError, EOFError, OverflowError) as error:
        print(f"input: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
