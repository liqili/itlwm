#!/usr/bin/env python3
"""Save every AWDL sync frame ForbiddenItlwm builds, for as long as it runs (needs -itlawdlframedump).

Usage: python3 awdl_frame_capture.py [out.jsonl]     Stop with Ctrl-C.

The driver keeps the last 64 frames it built, whole, and publishes them once a second (ITLAWDLFrameDumpTx); this
reads them every 2 seconds and appends each frame once to a JSON-lines file, so a stretch of minutes is complete.
Each poll also writes a line with the wall-clock time and the Mac's uptime, which lets a frame's uptime stamp be
turned into a wall-clock time and compared with another device's log (for example an iPhone's "AF parse error").
Frames that fail the driver's TLV structure check (ITLAWDLFrameDumpBad) are saved too, and summarised at the end.

The frames hold the Mac's AWDL address and, in service TLVs, its device name: keep the file local.
"""
import datetime
import json
import plistlib
import struct
import subprocess
import sys
import time

KEYS = ("ITLAWDLFrameDumpTx", "ITLAWDLFrameDumpBad", "ITLAWDLFrameDump")


def find(node, found):
    if isinstance(node, dict):
        for key in KEYS:
            if key in node and key not in found:
                found[key] = node[key]
        for value in node.values():
            find(value, found)
    elif isinstance(node, list):
        for value in node:
            find(value, found)


def entries(blob):
    off = 0
    while off + 8 <= len(blob):
        ms, length, channel, cut = struct.unpack_from("<IHBB", blob, off)
        yield ms, channel, cut, bytes(blob[off + 8:off + 8 + length])
        off += 8 + length


def tlv_problem(f):
    """The driver's frameTlvProblem: 0 sound, 1 past the end, 2 left over, 3 repeated core TLV, 4 sequence length."""
    if len(f) < 40:
        return 1, 0
    seen = set()
    at = 40
    while at < len(f):
        if len(f) - at < 3:
            return 2, at
        t, n = f[at], f[at + 1] | f[at + 2] << 8
        if n > len(f) - at - 3:
            return 1, at
        if t in (4, 5, 18, 24):
            if t in seen:
                return 3, at
            seen.add(t)
        if t == 18 and n != 41:
            return 4, at
        at += 3 + n
    return 0, 0


def read():
    out = subprocess.run(["ioreg", "-a", "-l", "-w0", "-d1"], check=True, capture_output=True).stdout
    found = {}
    find(plistlib.loads(out), found)
    return found


def main():
    path = sys.argv[1] if len(sys.argv) > 1 else "awdl-frames-%s.jsonl" % datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
    seen_tx, seen_bad = set(), set()
    counts = {"tx": 0, "bad": 0}
    problems = {}
    with open(path, "a") as out:
        print("saving to", path, "(Ctrl-C to stop)", flush=True)
        try:
            while True:
                found = read()
                wall = datetime.datetime.now().isoformat(timespec="milliseconds")
                uptime_ms = time.clock_gettime_ns(time.CLOCK_UPTIME_RAW) // 1000000
                out.write(json.dumps({"poll": wall, "uptime_ms": uptime_ms,
                                      "status": found.get("ITLAWDLFrameDump", "")}) + "\n")
                for key, kind, seen in (("ITLAWDLFrameDumpTx", "tx", seen_tx), ("ITLAWDLFrameDumpBad", "bad", seen_bad)):
                    for ms, channel, cut, data in entries(found.get(key, b"")):
                        mark = (ms, data[:64])
                        if mark in seen:
                            continue
                        seen.add(mark)
                        problem, offset = tlv_problem(data)
                        if problem:
                            problems[problem] = problems.get(problem, 0) + 1
                        counts[kind] += 1
                        out.write(json.dumps({"kind": kind, "ms": ms, "cut": cut, "problem": problem,
                                              "offset": offset, "hex": data.hex()}) + "\n")
                out.flush()
                time.sleep(2)
        except KeyboardInterrupt:
            pass
    print("frames saved: %u built, %u flagged by the driver; TLV problems found here: %s"
          % (counts["tx"], counts["bad"], problems or "none"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
