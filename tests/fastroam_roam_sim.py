"""Builds and runs tests/fastroam_roam_sim.cpp: the driver's ieee80211_fastroam.c through a modelled
FT roam (see the .cpp). The kernel headers the .c includes are replaced by empty files; the .cpp
defines what it needs before including the .c. ASan and UBSan on. -v prints every frame and the
ItlwmFastRoam string of each scenario."""
from pathlib import Path
import subprocess
import sys
import tempfile

root = Path(__file__).resolve().parents[1]
net80211 = root / "itl80211/openbsd/net80211"
stubs = ["sys/systm.h", "sys/mbuf.h", "sys/kernel.h", "net/if.h", "net/if_dl.h", "net/if_media.h",
         "netinet/if_ether.h", "sys/_arc4random.h", "net80211/ieee80211_var.h", "net80211/ieee80211_priv.h",
         "crypto/sha2.h", "crypto/aes.h", "crypto/cmac.h", "crypto/key_wrap.h", "pexpert/pexpert.h"]

with tempfile.TemporaryDirectory() as tmp:
    tmp = Path(tmp)
    for stub in stubs:
        (tmp / "stubs" / stub).parent.mkdir(parents=True, exist_ok=True)
        (tmp / "stubs" / stub).write_text("")
    binary = tmp / "fastroam_roam_sim"
    subprocess.run(["xcrun", "clang++", "-std=c++14", "-g", "-O1", "-fsanitize=address,undefined",
                    "-fno-sanitize-recover=undefined", "-Wall", "-Wno-unused-function", "-Wno-unused-variable",
                    "-I", str(tmp / "stubs"), "-I", str(root / "include"), "-I", str(net80211),
                    str(root / "tests/fastroam_roam_sim.cpp"), "-o", str(binary)], check=True)
    subprocess.run([str(binary)] + sys.argv[1:], check=True)
