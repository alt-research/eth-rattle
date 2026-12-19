"""Writes crates/curves/src/kzg-tests.txt from the tests of c-kzg-4844.

    python3 tools/gen_kzg_tests.py c-kzg-4844/tests > crates/curves/src/kzg-tests.txt

Those are YAML files, with megabytes of blobs and cells. Most of them are easy to
make, so this writes only how. It stops if one of them isn't what that gives.
"""

import glob
import hashlib
import os
import re
import sys

R = 0x73EDA753299D7D483339D80809A1D80553BDA402FFFE5BFEFFFFFFFF00000001
BLOB_SIZE = 131072

START = """\
# Tests of c-kzg-4844, written by tools/gen_kzg_tests.py. Each line has a function, a
# test's name, what comes out, and the input. `null` comes out if the input is bad.
#
# Lists have commas, and `-` is an empty one. `x*3` stands for x three times.
#
# Blobs: `all:x` has only values x. `one:i:x` has x at place i, and zeros. `powers:b`
# has b^256, b^257 and so on. A size after `/` cuts it off there or adds zeros.
# Cells: `blob@3` is a cell of the blob with its extension, and `blob@0-127` all of them.
# Instead of all cells that come out, this has their SHA-256."""

FUNCTIONS = {
    "verify_kzg_proof": ["commitment", "z", "y", "proof"],
    "verify_blob_kzg_proof": ["blob", "commitment", "proof"],
    "verify_blob_kzg_proof_batch": ["blobs", "commitments", "proofs"],
    "compute_challenge": ["blob", "commitment"],
    "compute_cells": ["blob"],
    "verify_cell_kzg_proof_batch": ["commitments", "cell_indices", "cells", "proofs"],
    "compute_verify_cell_kzg_proof_batch_challenge": [
        "commitments",
        "commitment_indices",
        "cell_indices",
        "cosets_evals",
        "proofs",
    ],
}


def parse(path):
    """The members of a file, each as a list of its values. These files have so
    few forms that this is enough to read them."""
    members, name = {}, None
    with open(path) as file:
        text = re.sub(r",\s*\n\s*", ", ", file.read())
    for line in text.splitlines():
        start = re.match(r"\s*(\w+):\s*(.*)$", line)
        if start:
            name, rest = start.groups()
            members[name] = []
        else:
            rest = line.strip(" -")
        values = [value.strip("' ") for value in rest.strip("[]").split(",")]
        members[name] += [value for value in values if value]
    return members


def make(name):
    """The blob with this name."""
    name, _, size = name.partition("/")
    kind, *rest = name.split(":")
    if kind == "all":
        blob = bytes.fromhex(rest[0]) * 4096
    elif kind == "one":
        place = 32 * int(rest[0])
        blob = bytes(place) + bytes.fromhex(rest[1])
        blob += bytes(BLOB_SIZE - len(blob))
    else:
        powers = (pow(int(rest[0]), 256 + i, R) for i in range(4096))
        blob = b"".join(power.to_bytes(32, "big") for power in powers)
    size = int(size or BLOB_SIZE)
    return (blob + bytes(size))[:size]


def describe(blob):
    blob = bytes.fromhex(blob[2:])
    values = [blob[i : i + 32].hex() for i in range(0, len(blob), 32)]
    others = [i for i, value in enumerate(values) if value != values[0]]
    if not others:
        name = f"all:{values[0]}"
    elif len(others) == 1 and int(values[0], 16) == 0:
        name = f"one:{others[0]}:{values[others[0]]}"
    else:
        bases = {pow(base, 256, R): base for base in (2, 3, 5)}
        name = f"powers:{bases[int(values[0], 16)]}"
    if len(blob) != BLOB_SIZE:
        name += f"/{len(blob)}"
    assert make(name) == blob
    return name


def shorter(items):
    """A list in which equal neighbours are only counted."""
    out, start = [], 0
    for end in range(1, len(items) + 1):
        if end == len(items) or items[end] != items[start]:
            count = end - start
            out.append(items[start] + (f"*{count}" if count > 1 else ""))
            start = end
    return ",".join(out) or "-"


def write_cells(cells, known):
    """`known` has the official cells of some blobs."""
    for name, all_cells in known.items():
        if cells == all_cells:
            return f"{name}@0-127"
    places = {
        cell: f"{name}@{i}"
        for name, all_cells in known.items()
        for i, cell in enumerate(all_cells)
    }
    return shorter([places.get(cell, cell.removeprefix("0x")) for cell in cells])


def main():
    tests = {}
    for function in FUNCTIONS:
        pattern = os.path.join(sys.argv[1], function, "*", "*", "data.yaml")
        paths = sorted(glob.glob(pattern))
        assert paths
        tests[function] = [(path.split(os.sep)[-2], parse(path)) for path in paths]
    known = {}
    for _, test in tests["compute_cells"]:
        if test["output"] != ["null"]:
            known[describe(test["blob"][0])] = test["output"]

    print(START)
    for function, names in FUNCTIONS.items():
        for name, test in tests[function]:
            row = [function, name.partition("_case_")[2] or name]
            output = test["output"]
            if len(output) > 1:
                cells = bytes.fromhex("".join(cell[2:] for cell in output))
                output = [hashlib.sha256(cells).hexdigest()]
            row.append(output[0].removeprefix("0x"))
            for member in names:
                items = test[member]
                if member.startswith("blob"):
                    items = [describe(blob) for blob in items]
                elif member == "cells":
                    items = write_cells(items, known).split(",")
                elif member == "cosets_evals":
                    values = "".join(value[2:] for value in items)
                    cells = re.findall(".{4096}", values)
                    assert 4096 * len(cells) == len(values)
                    items = write_cells(["0x" + cell for cell in cells], known).split(",")
                if items != ["-"]:
                    items = shorter([item.removeprefix("0x") for item in items])
                row.append(items if isinstance(items, str) else "-")
            print(" ".join(row))


if __name__ == "__main__":
    main()
