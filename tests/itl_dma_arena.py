"""Builds and runs tests/itl_dma_arena.cpp: ItlDmaArena's allocate/deallocate/retireFrees/reclaim, taken
from itl80211/ItlDma.cpp as they are (AIRPORT_VTD), over stub IOKit types. ASan and UBSan on."""
from pathlib import Path
import re
import subprocess
import sys
import tempfile

root = Path(__file__).resolve().parents[1]
source = (root / "itl80211/ItlDma.cpp").read_text()
start = source.index("bool ItlDmaArena::allocate(")
end = source.index("void ItlDmaArena::destroy()")
functions = source[start:end]

stub = r"""
#pragma once
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
struct IOBufferMemoryDescriptor; struct IODMACommand; struct IOMapper; struct IOService;
struct IOSimpleLock { int held; };
inline void IOSimpleLockLock(IOSimpleLock *l) { if (l->held++) abort(); }
inline void IOSimpleLockUnlock(IOSimpleLock *l) { if (--l->held) abort(); }
enum { kIOPCIConfigCommand = 4, kIOPCICommandBusMaster = 4 };
struct IOPCIDevice { uint16_t command; uint16_t configRead16(int) { return command; } };
#define IOLog(...) printf(__VA_ARGS__)
[[noreturn]] inline void panic(const char *s) { fprintf(stderr, "panic: %s\n", s); abort(); }
#include <strings.h>
"""

with tempfile.TemporaryDirectory() as tmp:
    tmp = Path(tmp)
    for name in ["IOBufferMemoryDescriptor.h", "IODMACommand.h", "IOMapper.h", "IOLocks.h", "pci/IOPCIDevice.h"]:
        path = tmp / "IOKit" / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("#include <iokit_stub.h>\n")
    (tmp / "iokit_stub.h").write_text(stub)
    (tmp / "arena_functions.inc").write_text(functions)
    binary = tmp / "itl_dma_arena"
    subprocess.run(["xcrun", "clang++", "-std=c++14", "-g", "-O1", "-fsanitize=address,undefined",
                    "-fno-sanitize-recover=undefined", "-Wall", "-DAIRPORT_VTD", "-I", str(tmp),
                    "-I", str(root / "itl80211"), str(root / "tests/itl_dma_arena.cpp"), "-o", str(binary)],
                   check=True)
    subprocess.run([str(binary)] + sys.argv[1:], check=True)
