"""Compile the real itlAWDLAwStart / itlAWDLAwEnd / itlAWDLClockState from ItlIwx.cpp against host stubs and drive
them as Ventura's legacy AW timer does, with the -itlawdlnostation listener up and no scheduler.

Tests event contents and timing against the driver's own clock math, not IO80211 or the radio.
"""
from pathlib import Path
import subprocess
import sys
import tempfile

root = Path(__file__).resolve().parents[1]


def cut(source, start_marker, end_marker="\n}\n"):
    start = source.index(start_marker)
    end = source.index(end_marker, start) + len(end_marker)
    return source[start:end]


def main():
    source = (root / "itlwm/hal_iwx/ItlIwx.cpp").read_text()
    bodies = [
        cut(source, "volatile uint32_t itlAWDLAwStartFollowing;"),   # through the end of itlAWDLAwStart
        cut(source, "bool itlAWDLAwEnd(uint8_t *out, size_t length)\n{"),
        cut(source, "bool itlAWDLClockState(ItlAWDL::ElectionAdvert *advert, ItlAWDL::Clock *clock)\n{"),
    ]
    harness = (root / "tests/awdl_nostation_awstart_host.cpp").read_text()
    program = harness.replace("// DRIVER_IMPLEMENTATIONS", "\n".join(bodies))
    with tempfile.TemporaryDirectory(prefix="itlwm-nostation-awstart-") as directory:
        src = Path(directory) / "test.cpp"
        src.write_text(program)
        output = Path(directory) / "test"
        subprocess.run(["xcrun", "clang++", "-std=c++14", "-I" + str(root / "include"),
                        "-fsanitize=address,undefined", str(src), "-o", str(output)], check=True)
        result = subprocess.run([str(output)], capture_output=True, text=True, timeout=60)
        sys.stdout.write(result.stdout + result.stderr)
        return result.returncode


if __name__ == "__main__":
    sys.exit(main())
