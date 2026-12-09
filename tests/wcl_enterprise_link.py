"""Run the actual net80211 decision of whether entering RUN raises the link.

The BSD interface's output thread runs only while the link is up, so this decides
whether frames from user space can be sent right after association. Only the
flags are simulated: no firmware, RF, or macOS. From runmain's patch in #69. The
same truth table runs over the WCL body (ic_wcl_enterprise) and the Sonoma body
(the negotiated 802.1X AKM), the two sides of ieee80211_run_raises_link.
"""
from pathlib import Path
import subprocess
import tempfile

root = Path(__file__).resolve().parents[1]
source = (root / "itl80211/openbsd/net80211/ieee80211_proto.c").read_text()


def block(start):
    opening = source.index("{", source.index(start))
    depth = 1
    end = opening + 1
    while depth:
        depth += (source[end] == "{") - (source[end] == "}")
        end += 1
    return source[opening:end]


signature = "\nieee80211_run_raises_link(struct ieee80211com *ic, struct ieee80211_node *ni)"

# The WCL builds (Tahoe, Sequoia) know the join is enterprise from ic_wcl_enterprise; Sonoma
# (IO80211FAMILY_V2, no WCL) reads the AKM the association negotiated. One function, two bodies
# behind AIRPORT_WCL; run the same truth table over both.
COMMON = r'''
#include <cassert>
#include <cstdio>
constexpr unsigned IEEE80211_F_RSNON = 1;
enum ieee80211_akm { IEEE80211_AKM_8021X = 0x1, IEEE80211_AKM_PSK = 0x2,
    IEEE80211_AKM_SHA256_8021X = 0x4 };
[[maybe_unused]] static bool ieee80211_is_8021x_akm(ieee80211_akm akm) {
    return (unsigned(akm) & (IEEE80211_AKM_8021X | IEEE80211_AKM_SHA256_8021X)) != 0;
}
struct ieee80211_node { int ni_port_valid = 0; unsigned ni_rsnakms = 0; };
struct ieee80211com { unsigned ic_flags = 0; bool ic_wcl_enterprise = false; };
static int ieee80211_run_raises_link(struct ieee80211com *ic, struct ieee80211_node *ni)
''' + block(signature) + r'''
static bool raised(bool rsn, bool enterprise, bool portValid) {
    ieee80211com ic;
    ieee80211_node ni;
    ic.ic_flags = rsn ? IEEE80211_F_RSNON : 0;
#ifdef AIRPORT_WCL
    ic.ic_wcl_enterprise = enterprise;
#else
    ni.ni_rsnakms = enterprise ? IEEE80211_AKM_8021X : IEEE80211_AKM_PSK;
#endif
    ni.ni_port_valid = portValid;
    return ieee80211_run_raises_link(&ic, &ni) != 0;
}
int main() {
    // 802.1X: the system supplicant's EAP frames must go out before any key exists.
    assert(raised(true, true, false) && "an 802.1X network needs the link up to authenticate");
    // Personal: the driver's own handshake raises the link once the keys are in.
    assert(!raised(true, false, false) && "a personal network waits for its keys");
    // A handshake that finished before the RUN transition ran.
    assert(raised(true, false, true) && raised(true, true, true));
    // Open.
    assert(raised(false, false, false));
    puts(LABEL);
}
'''

with tempfile.TemporaryDirectory(prefix="wcl-enterprise-link-") as directory:
    for label, flag, message in [
        ("wcl", "-DAIRPORT_WCL",
         "WCL link at RUN: up for 802.1X, deferred for personal until keys, up for open (host fixture)"),
        ("sonoma", "-DIO80211FAMILY_V2",
         "Sonoma link at RUN: up for 802.1X, deferred for personal until keys, up for open (host fixture)"),
    ]:
        cpp = Path(directory) / ("test-%s.cpp" % label)
        exe = Path(directory) / ("test-%s" % label)
        cpp.write_text(COMMON.replace("LABEL", '"%s"' % message))
        subprocess.run(["clang++", "-std=c++14", "-Wall", "-Wextra", flag, str(cpp), "-o", str(exe)], check=True)
        subprocess.run([str(exe)], check=True)
