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


def require(test, message):
    if not test:
        raise RuntimeError(message)


def interrupt_recovery(probe, work, source):
    """Start from a renamed merge head whose directory sync failed."""
    for call in ("fsync", "ftruncate", "unlink"):
        for action in ("error=EIO", "signal=SIGKILL"):
            with tempfile.TemporaryDirectory(dir=work) as trial:
                files = Path(trial) / "fixture"
                shutil.copytree(source, files)
                pieces = files / "pieces-0"
                with pieces.open("ab") as stream:
                    stream.write(b"uncommitted")
                size = pieces.stat().st_size
                trace = Path(trial) / "recovery"
                fault = f"{call}:{action}:when=1"
                command = ["strace", "-qq", "-yy", "-o", trace,
                           "-e", "trace=fsync,ftruncate,unlink,rename",
                           "-e", "inject=" + fault, probe, "verify", "merge"]
                result = subprocess.run(command, cwd=trial, capture_output=True,
                                        text=True, timeout=90)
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
                check = subprocess.run([probe, "verify", "merge"], cwd=trial,
                                       check=True, capture_output=True, text=True, timeout=90)
                require(check.stdout.strip() == "new", "lost the published generation")
                print("recovery", fault, "new reopened twice", flush=True)


def exercise(probe, work, operation):
    seed = work / "seed"
    seed.mkdir()
    subprocess.run([probe, "seed", operation], cwd=seed, check=True)
    trace = work / "calls"

    def attempt(fault, expected):
        with tempfile.TemporaryDirectory(dir=work) as trial:
            files = Path(trial) / "fixture"
            shutil.copytree(seed / "fixture", files)
            command = ["strace", "-qq", "-yy", "-o", trace,
                       "-e", "trace=fsync,rename,renameat,renameat2,unlink,pwrite64"]
            if fault:
                command.extend(["-e", "inject=" + fault])
            result = subprocess.run(command + [probe, operation], cwd=trial,
                                    capture_output=True, text=True, timeout=90)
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
            if fault and expected == "new":
                require(all((files / name).is_file() for name in ["pieces-0", "table-0"]),
                        "old files removed before directory sync")
                if operation == "merge" and "error=EIO" in fault:
                    interrupt_recovery(probe, work, files)
            check = subprocess.run([probe, "verify", operation], cwd=trial, text=True,
                                   check=True, capture_output=True, timeout=90)
            actual = check.stdout.strip()
            require(actual in ("old", "new") and (expected is None or actual == expected),
                    f"{operation} {fault}: recovered {actual}, expected {expected}")
            print(operation, fault or "control", actual, "reopened twice", flush=True)
            return calls.splitlines()

    # Derive ordinals from a normal execution. Refuse to silently lose
    # coverage if the system starts using different syscalls.
    calls = attempt(None, "new")
    renames = [i for i, line in enumerate(calls) if line.startswith("rename")]
    require(len(renames) == 1 and "head.new" in calls[renames[0]], "expected one head replacement")
    switch = renames[0]
    rename = calls[switch].split("(")[0]
    syncs = [i for i, line in enumerate(calls) if line.startswith("fsync(")]
    require(len(syncs) >= 3 and syncs[-2] < switch < syncs[-1], "missing sync around head")
    require("head.new" in calls[syncs[-2]], "missing candidate sync")
    require(any(line.startswith("pwrite64(") for line in calls), "missing piece or table write")
    for action in ("error=EIO", "signal=SIGKILL"):
        for n, at in enumerate(syncs, 1):
            attempt(f"fsync:{action}:when={n}", "old" if at < switch else "new")
        # At the rename itself either complete generation can be visible.
        attempt(f"{rename}:{action}:when=1", "old" if action == "error=EIO" else None)
    attempt("pwrite64:error=ENOSPC:when=1", "old")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("probe", type=Path)
    args = parser.parse_args()
    for op in ("save", "merge", "copy"):
        with tempfile.TemporaryDirectory(prefix="rattle-cut-") as work:
            exercise(args.probe.resolve(strict=True), Path(work), op)


if __name__ == "__main__":
    main()
