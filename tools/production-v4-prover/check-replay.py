#!/usr/bin/env python3
"""Check a new replay worker against your current one on this GPU.

Both workers replay the same 64 random inputs, one at a time and in batches
of 1 to 64, plus one full (proof-path) replay. Every output is compared
byte for byte (SHA-256 per lane), and the speed of each worker is printed.
Stop the pool first: the check needs the GPU and loads the model once per
worker. It takes about 5 to 15 minutes. Only the Python 3 standard library
is used.

  python3 check-replay.py --bank /path/MODEL-V2.bank \
      --old /path/current/cmfd-v4-replay --new production-v4/cmfd-v4-replay
"""
import argparse
import hashlib
import os
import random
import shutil
import subprocess
import sys
import tempfile
import time

LANE_BYTES = 128 * 4096 * 4          # one final activation
PER_LANE = (384 + 1) * 20            # one coefficient set
# Include the previous fixed batch of 33 and partial tiles across the miner's range.
SIZES = (1, 2, 3, 4, 6, 8, 9, 12, 15, 16, 18, 21, 24, 27, 30, 32, 33, 36, 39, 42, 45, 48, 51, 54, 57, 60, 63, 64)


class Worker:
    def __init__(self, path, bank):
        self.process = subprocess.Popen(
            [path, "--server", bank], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT, text=True, bufsize=1)
        self.banner = self.wait("CMFD_V4_REPLAY_READY")

    def wait(self, marker):
        lines = []
        for line in self.process.stdout:
            line = line.rstrip("\n")
            lines.append(line)
            if line == marker:
                return lines
        sys.exit("worker stopped:\n" + "\n".join(lines[-15:]))

    def run(self, fields):
        started = time.time()
        self.process.stdin.write("\t".join(fields) + "\n")
        self.process.stdin.flush()
        self.wait("CMFD_V4_REPLAY_DONE")
        return time.time() - started

    def run_digest(self, count, coefficients, challenges, prefix):
        self.process.stdin.write(
            "\t".join(["RUNBATCHDIGEST", str(count), coefficients, prefix, challenges]) + "\n")
        self.process.stdin.flush()
        self.wait("CMFD_V4_REPLAY_DONE")
        with open(prefix + "-final-digest.bin", "rb") as handle:
            data = handle.read()
        if len(data) != count * 32:
            sys.exit(f"digest file has {len(data)} bytes, expected {count * 32}")
        return [hashlib.sha256(data[i * 32:(i + 1) * 32]).hexdigest()
                for i in range(count)]

    def run_cancel(self, count, coefficients, challenges, prefix):
        # Answer the first search checkpoint with CANCEL; the worker must
        # stop the batch instead of finishing it.
        self.process.stdin.write(
            "\t".join(["RUNBATCHDIGESTPOLL", str(count), coefficients, prefix, challenges]) + "\n")
        self.process.stdin.flush()
        for line in self.process.stdout:
            line = line.rstrip("\n")
            if line == "CMFD_V4_SEARCH_POLL":
                self.process.stdin.write("CANCEL\n")
                self.process.stdin.flush()
                break
        else:
            sys.exit("worker stopped before a search poll")
        for line in self.process.stdout:
            if line.rstrip("\n") == "CMFD_V4_SEARCH_CANCELLED":
                return
        sys.exit("worker stopped after CANCEL without CMFD_V4_SEARCH_CANCELLED")

    def close(self):
        self.process.stdin.write("QUIT\n")
        self.process.stdin.flush()
        self.process.wait(timeout=60)


def lane_hashes(path, count):
    with open(path, "rb") as handle:
        data = handle.read()
    if len(data) != count * LANE_BYTES:
        sys.exit(f"{path} has {len(data)} bytes, expected {count * LANE_BYTES}")
    return [hashlib.sha256(data[i * LANE_BYTES:(i + 1) * LANE_BYTES]).hexdigest()
            for i in range(count)]


def check(label, path, bank, lanes, scratch):
    worker = Worker(path, bank)
    for line in worker.banner:
        if line.startswith(("device=", "gemm_backend", "fused_self_check")):
            print(f"  {label}: {line}", flush=True)
    result = {"single": [], "batch": {}, "speed": {}}
    coefficients = os.path.join(scratch, "c.bin")
    prefix = os.path.join(scratch, "o")
    seconds = 0.0
    for lane in lanes[:8]:
        with open(coefficients, "wb") as handle:
            handle.write(lane)
        seconds += worker.run(["RUN", "search", coefficients, prefix])
        result["single"] += lane_hashes(prefix + "-final-activation.bin", 1)
    result["speed"]["one at a time"] = 8 / seconds
    for size in SIZES:
        hashes, seconds = [], 0.0
        for start in range(0, len(lanes), size):
            chunk = lanes[start:start + size]
            with open(coefficients, "wb") as handle:
                handle.write(b"".join(chunk))
            seconds += worker.run(["RUNBATCH", str(len(chunk)), coefficients, prefix])
            hashes += lane_hashes(prefix + "-final-activation.bin", len(chunk))
        result["batch"][size] = hashes
        result["speed"][f"batch {size}"] = len(lanes) / seconds
    # Digest batches (RUNBATCHDIGEST) hash every lane on the GPU; compare
    # them at the default size and at the range edges.
    result["digest"] = {}
    challenges = os.path.join(scratch, "ch.bin")
    for size in (1, 33, 64):
        chunk = lanes[:size]
        with open(coefficients, "wb") as handle:
            handle.write(b"".join(chunk))
        with open(challenges, "wb") as handle:
            handle.write(b"".join(bytes([i % 256]) * 32 for i in range(size)))
        result["digest"][size] = worker.run_digest(size, coefficients, challenges, prefix)
    # A CANCEL must not poison the next batch: run a cancelled batch, then
    # a full batch and compare it with the pre-cancel reference.
    chunk = lanes[:33]
    with open(coefficients, "wb") as handle:
        handle.write(b"".join(chunk))
    with open(challenges, "wb") as handle:
        handle.write(b"".join(bytes([i % 256]) * 32 for i in range(33)))
    worker.run_cancel(33, coefficients, challenges, prefix)
    worker.run(["RUNBATCH", "33", coefficients, prefix])
    result["after_cancel"] = lane_hashes(prefix + "-final-activation.bin", 33)
    with open(coefficients, "wb") as handle:
        handle.write(lanes[0])
    worker.run(["RUN", "full", coefficients, prefix])
    full = {}
    for name in sorted(os.listdir(scratch)):
        if name.startswith("o-"):
            digest = hashlib.sha256()
            with open(os.path.join(scratch, name), "rb") as handle:
                for block in iter(lambda: handle.read(1 << 24), b""):
                    digest.update(block)
            full[name] = digest.hexdigest()
    result["full"] = full
    worker.close()
    for name in os.listdir(scratch):
        os.remove(os.path.join(scratch, name))
    for name, value in result["speed"].items():
        print(f"  {label}: {name:14} {value:6.2f} replays/s", flush=True)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--bank", required=True, help="MODEL-V2.bank")
    parser.add_argument("--old", required=True, help="the replay worker you run now")
    parser.add_argument("--new", required=True, help="the replay worker from this kit")
    parser.add_argument("--scratch", help="empty work folder (default: a new temp folder)")
    args = parser.parse_args()
    scratch = args.scratch or tempfile.mkdtemp(prefix="cmfd-check-replay-")
    os.makedirs(scratch, exist_ok=True)
    rng = random.Random(20261008)
    lanes = [bytes(rng.getrandbits(8) for _ in range(PER_LANE)) for _ in range(64)]
    print("old worker", flush=True)
    old = check("old", args.old, args.bank, lanes, scratch)
    print("new worker", flush=True)
    new = check("new", args.new, args.bank, lanes, scratch)
    if not args.scratch:
        shutil.rmtree(scratch, ignore_errors=True)
    reference = old["batch"][1]
    problems = []
    if old["single"] != reference[:8] or new["single"] != reference[:8]:
        problems.append("one at a time")
    for size in SIZES:
        if old["batch"][size] != reference or new["batch"][size] != reference:
            problems.append(f"batch {size}")
    if new["full"] != old["full"]:
        problems.append("full replay")
    if new["digest"] != old["digest"]:
        problems.append("digest batches")
    if new["after_cancel"] != old["after_cancel"] or new["after_cancel"] != reference[:33]:
        problems.append("batch after CANCEL")
    if problems:
        print("RESULT: DIFFERENT on " + ", ".join(problems) + " - do not use the new worker; please send us this output")
        sys.exit(1)
    print("RESULT: IDENTICAL - one at a time, every batch size, digest batches, batch after CANCEL and the full replay match byte for byte")


if __name__ == "__main__":
    main()
