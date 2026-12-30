"""Inject I/O failures and SIGKILL into a private disk fixture on Linux.

    cargo build --release -p disk --example power_cut
    python3 tools/power_cuts/faults.py target/release/examples/power_cut

Requires strace with syscall injection. Only a new child is traced. Unlike
cut.sh this checks publication order, not loss of a device's write cache.
"""

import argparse
from pathlib import Path
import shutil
import signal
import subprocess
import tempfile

OPERATIONS = ("save", "merge", "copy", "switch", "retry")
# This operation commits to a file that holds more than it wants, so
# the abandoned tail has to go before the data is synced.
CUTS = ("retry",)
TRACED = "fsync,ftruncate,rename,renameat,renameat2,unlink,pwrite64"


def require(test, message):
    if not test:
        raise RuntimeError(message)


def traced(cwd, trace, fault, probe, arguments):
    command = ["strace", "-qq", "-yy", "-o", trace, "-e", "trace=" + TRACED]
    if fault:
        command.extend(["-e", "inject=" + fault])
    return subprocess.run(command + [probe] + arguments, cwd=cwd, capture_output=True,
                          text=True, timeout=90)


def interrupt_recovery(probe, work, source, operation, pieces_name):
    """Start from a renamed head whose directory sync failed."""
    for call in ("fsync", "ftruncate", "unlink"):
        for action in ("error=EIO", "signal=SIGKILL"):
            with tempfile.TemporaryDirectory(dir=work) as trial:
                files = Path(trial) / "fixture"
                shutil.copytree(source, files)
                # The crash has also left a table that no head names, so
                # the cleanup has something to remove for every operation.
                shutil.copy(files / "table-0", files / "table-9")
                pieces = files / pieces_name
                with pieces.open("ab") as stream:
                    stream.write(b"uncommitted")
                size = pieces.stat().st_size
                trace = Path(trial) / "recovery"
                fault = f"{call}:{action}:when=1"
                result = traced(trial, trace, fault, probe, ["verify", operation])
                calls = trace.read_text()
                expected = 65 if action == "error=EIO" else -signal.SIGKILL
                require(result.returncode == expected, f"{fault}: {result.stderr}")
                require("INJECTED" in calls if expected == 65 else "SIGKILL" in calls, fault)
                require("rename(" not in calls, "injection missed the first recovery")
                if call == "fsync":
                    require("ftruncate(" not in calls and "unlink(" not in calls,
                            "changed a generation before the directory was synced")
                    require(pieces.stat().st_size == size and (files / "table-0").exists(),
                            "lost the old index or tail on a failed barrier")
                else:
                    require(0 <= calls.find("fsync(") < calls.find(call + "("),
                            "cleanup preceded the directory sync")
                check = traced(trial, work / "again", None, probe, ["verify", operation])
                require(check.returncode == 0 and check.stdout.strip() == "new",
                        f"lost the published generation: {check.stderr}")
                print("recovery", operation, fault, "new reopened twice", flush=True)


def exercise(probe, work, operation):
    seed = work / "seed"
    seed.mkdir()
    subprocess.run([probe, "seed", operation], cwd=seed, check=True)
    trace = work / "calls"
    repair = work / "repair"

    def attempt(fault, expected, cut_check=False):
        with tempfile.TemporaryDirectory(dir=work) as trial:
            files = Path(trial) / "fixture"
            shutil.copytree(seed / "fixture", files)
            result = traced(trial, trace, fault, probe, [operation])
            calls = trace.read_text()
            if not fault:
                code = 0
            elif "signal=" in fault:
                code = -signal.SIGKILL
                require("SIGKILL" in calls, fault)
            else:
                # On directory sync failure after rename the caller must
                # stop. Returning a recoverable write error would be wrong.
                code = 101 if expected == "new" else 65
                require("INJECTED" in calls, fault)
            require(result.returncode == code,
                    f"{operation} {fault}: exit {result.returncode}, expected {code}: {result.stderr}")
            lines = calls.splitlines()
            if cut_check:
                cut = [i for i, line in enumerate(lines) if line.startswith("ftruncate(")]
                writes = [i for i, line in enumerate(lines) if line.startswith("pwrite64(")]
                syncs = [i for i, line in enumerate(lines) if line.startswith("fsync(")]
                # The first fsync belongs to opening the files.
                require(len(cut) == 1 and writes[-1] < cut[0] < syncs[1],
                        f"{operation}: the abandoned tail was not cut before the data was synced")
            if fault and expected == "new":
                require(all((files / name).is_file() for name in ["pieces-0", "table-0"]),
                        "old files removed before directory sync")
                if "error=EIO" in fault:
                    interrupt_recovery(probe, work, files, operation,
                                       "pieces-1" if operation == "copy" else "pieces-0")
            check = traced(trial, repair, None, probe, ["verify", operation])
            require(check.returncode == 0, f"{operation} {fault}: verify failed: {check.stderr}")
            actual = check.stdout.strip()
            require(actual in ("old", "new") and (expected is None or actual == expected),
                    f"{operation} {fault}: recovered {actual}, expected {expected}")
            if cut_check:
                # A restart after that commit has nothing to repair.
                require("ftruncate(" not in repair.read_text(),
                        f"{operation}: the restart had to cut the file again")
            print(operation, "cut control" if cut_check else (fault or "control"), actual,
                  "reopened twice", flush=True)
            return lines

    # Derive ordinals from a normal execution. Refuse to silently lose
    # coverage if the system starts using different syscalls.
    lines = attempt(None, "new")
    renames = [i for i, line in enumerate(lines) if line.startswith("rename")]
    require(len(renames) == 1 and "head.new" in lines[renames[0]], "expected one head replacement")
    switch = renames[0]
    rename = lines[switch].split("(")[0]
    syncs = [i for i, line in enumerate(lines) if line.startswith("fsync(")]
    require(len(syncs) >= 3 and syncs[-2] < switch < syncs[-1], "missing sync around head")
    require("head.new" in lines[syncs[-2]], "missing candidate sync")
    require(any(line.startswith("pwrite64(") for line in lines), "missing piece or table write")
    for action in ("error=EIO", "signal=SIGKILL"):
        for n, at in enumerate(syncs, 1):
            attempt(f"fsync:{action}:when={n}", "old" if at < switch else "new")
        # At the rename itself either complete generation can be visible.
        attempt(f"{rename}:{action}:when=1", "old" if action == "error=EIO" else None)
    attempt("pwrite64:error=ENOSPC:when=1", "old")
    if operation in CUTS:
        attempt(None, "new", cut_check=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("probe", type=Path)
    parser.add_argument("operations", nargs="*", choices=OPERATIONS)
    args = parser.parse_args()
    for op in args.operations or OPERATIONS:
        with tempfile.TemporaryDirectory(prefix="rattle-cut-") as work:
            exercise(args.probe.resolve(strict=True), Path(work), op)


if __name__ == "__main__":
    main()
