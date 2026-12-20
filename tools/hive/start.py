"""Starts eth-rattle in hive, which says in environment variables what it wants."""

import json
import os
import pathlib
import socket

# The names of forks in a genesis file, and in hive's variables.
BLOCKS = {
    "homesteadBlock": "FORK_HOMESTEAD",
    "daoForkBlock": "FORK_DAO_BLOCK",
    "eip150Block": "FORK_TANGERINE",
    "eip155Block": "FORK_SPURIOUS",
    "eip158Block": "FORK_SPURIOUS",
    "byzantiumBlock": "FORK_BYZANTIUM",
    "constantinopleBlock": "FORK_CONSTANTINOPLE",
    "petersburgBlock": "FORK_PETERSBURG",
    "istanbulBlock": "FORK_ISTANBUL",
    "muirGlacierBlock": "FORK_MUIR_GLACIER",
    "berlinBlock": "FORK_BERLIN",
    "londonBlock": "FORK_LONDON",
    "arrowGlacierBlock": "FORK_ARROW_GLACIER",
    "grayGlacierBlock": "FORK_GRAY_GLACIER",
    "mergeNetsplitBlock": "MERGE_BLOCK_ID",
    "terminalTotalDifficulty": "TERMINAL_TOTAL_DIFFICULTY",
}
TIMES = "shanghai cancun prague osaka bpo1 bpo2 bpo3 bpo4 bpo5 amsterdam bogota".split()
# Blobs of a fork: how many there should be, how many there can be, and how fast the price
# changes, if hive doesn't say it.
BLOBS = {
    "cancun": (3, 6, 3338477),
    "prague": (6, 9, 5007716),
    "osaka": (6, 9, 5007716),
    "bpo1": (10, 15, 8346193),
    "bpo2": (14, 21, 11684671),
}


def wanted(name):
    """One of hive's variables as a number, or None."""
    value = os.environ.get("HIVE_" + name, "")
    return int(value, 0) if value else None


def configuration():
    out = {"chainId": wanted("CHAIN_ID") or 1}
    for field, name in BLOCKS.items():
        out[field] = wanted(name)
    if wanted("FORK_DAO_VOTE") is not None:
        out["daoForkSupport"] = wanted("FORK_DAO_VOTE") == 1
    schedule = {}
    for fork in TIMES:
        name = fork.upper()
        start = wanted(name + "_TIMESTAMP")
        out[fork + "Time"] = start
        usual = BLOBS.get(fork, (None, None, None))
        fields = ("TARGET", "MAX", "BASE_FEE_UPDATE_FRACTION")
        given = [wanted("%s_BLOB_%s" % (name, field)) for field in fields]
        target, most, fraction = (a if a is not None else b for a, b in zip(given, usual))
        if start is not None and target is not None:
            schedule[fork] = {"target": target, "max": most, "baseFeeUpdateFraction": fraction}
    out["blobSchedule"] = schedule
    contract = os.environ.get("HIVE_DEPOSIT_CONTRACT_ADDRESS")
    out["depositContractAddress"] = contract or "0x00000000219ab540356cBB839Cbe05303d7705Fa"
    out["hegotaDevnet"] = wanted("HEGOTA_DEVNET")
    return {name: value for name, value in out.items() if value is not None}


def main():
    genesis = json.loads(pathlib.Path("/genesis.json").read_text())
    genesis["config"] = configuration()
    pathlib.Path("/network.json").write_text(json.dumps(genesis))
    # Hive's own secret, which its suites know.
    pathlib.Path("/jwt.hex").write_text(b"secret".hex() * 5 + "7365")

    options = ["--genesis", "/network.json", "--data", "/data", "--jwt", "/jwt.hex"]
    options += ["--engine", "0.0.0.0:8551", "--rpc", "0.0.0.0:8545", "--testing", "on"]
    options += ["--listen", socket.gethostbyname(socket.gethostname()) + ":30303"]
    kind = os.environ.get("HIVE_NODETYPE") or "full"
    if kind not in ("full", "archive", "snap"):
        raise SystemExit("no such kind of node: " + kind)
    options += ["--sync", "snap" if kind == "snap" else "full"]
    if os.environ.get("HIVE_BOOTNODE"):
        options += ["--peers", os.environ["HIVE_BOOTNODE"]]

    # The client takes one file, with all blocks one after another.
    files = [pathlib.Path("/chain.rlp")]
    files += sorted(pathlib.Path("/blocks").glob("*"), key=lambda file: int(file.stem))
    blocks = b"".join(file.read_bytes() for file in files if file.exists())
    if blocks:
        pathlib.Path("/all.rlp").write_bytes(blocks)
        options += ["--import", "/all.rlp"]
    print("client", *options)
    os.execv("/usr/local/bin/client", ["client", *options])


if __name__ == "__main__":
    main()
