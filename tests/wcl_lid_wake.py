"""Exercise the actual PM and radio methods; inject only IOKit and firmware callbacks."""
from pathlib import Path
import subprocess
import tempfile

root = Path(__file__).resolve().parents[1]
cpp = (root / "ForbiddenItlwm/AirportItlwmV2.cpp").read_text()
wcl = (root / "ForbiddenItlwm/WCL/WCL.cpp").read_text()
start = wcl.index("case IEEE80211_EVT_DRIVER_READY:", wcl.index("::handleWCLEvent("))
delivery = wcl[start:wcl.index("case IEEE80211_EVT_BEACON:", start)]
assert delivery.index("consumeMacReconfiguration") < delivery.index("wclPost(AirportWCL::DriverAvailable")
assert delivery.index("wclPost(AirportWCL::DriverAvailable") < delivery.index("lidWakeAvailability(ready)")

sigs = ("static bool wokeFromClamshell()", "void AirportItlwm::lidWakeAvailability(",
        "void AirportItlwm::restoreLidRadio()", "void AirportItlwm::setPowerStateOff()",
        "void AirportItlwm::setPowerStateOn()", "IOReturn AirportItlwm::\nsetPOWER(",
        "void AirportItlwm::enableAdapterWhenPowered()")
bodies = []
for sig in sigs:
    i = cpp.index(sig)
    bodies.append(cpp[i:cpp.index("\n}", i) + 2])
with tempfile.TemporaryDirectory(prefix="forbidden-lid-wake-") as d:
    path = Path(d)
    (path / "wake.inc").write_text("\n\n".join(bodies))
    prog = path / "test"
    subprocess.run(["xcrun", "clang++", "-std=c++14", "-Wall", "-Wextra", "-Werror",
                    "-Wno-unused-parameter", "-fsanitize=address,undefined", "-I", d,
                    str(root / "tests/wcl_lid_wake_host.cpp"), "-o", str(prog)], check=True)
    subprocess.run([str(prog)], check=True, timeout=10)
