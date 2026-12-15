#!/usr/bin/env python3
"""WPA3-Enterprise needs protected management frames (docs/WPA2-ENTERPRISE-PLAN.md G9).

1. The candidate check net80211 runs on every scanned AP (the RSN part of ieee80211_match_bss) and
   ieee80211_choose_rsnparams are cut from ieee80211_node.c and run against the APs that matter,
   with the capabilities AirportWCL::joinCapabilities (WCL.hpp) gives each kind of join:
   - a WPA3-Enterprise-only AP (AKM SHA256-802.1X, PMF required) was refused without -itlwmwpa3 and
     is now joined with SHA256-802.1X and PMF;
   - WPA2/WPA3-Enterprise transition and plain WPA2-Enterprise APs still join, PMF when offered;
   - every personal, SAE, open and WEP join gets exactly the capabilities it had before, also right
     after an enterprise join; with -itlwmwpa3 nothing changes at all;
   - a WPA3-Enterprise 192-bit AP (AKM 12, GCMP-256, BIP-GMAC-256) is still refused: not supported.
2. startWCLJoin and leaveWCLNetwork differ from BASE only by the G9 lines. BASE is the fast-roaming
   tip (cdc08a2): the v2 commit (5e07ed0) plus 802.11r/k/v, which reached master alongside G9.
"""
from pathlib import Path
import subprocess
import sys
import tempfile
from g10_strip import strip   # the code as it was before G10 (192-bit mode); suiteb_differential.py checks it

root = Path(__file__).resolve().parents[1]
BASE = sys.argv[1] if len(sys.argv) > 1 else "cdc08a2"
node = strip("itl80211/openbsd/net80211/ieee80211_node.c", (root / "itl80211/openbsd/net80211/ieee80211_node.c").read_text())
wcl = strip("AirportItlwm/WCL/WCL.cpp", (root / "AirportItlwm/WCL/WCL.cpp").read_text())


def body(source, signature):
    opening = source.index("{", source.index(signature))
    depth, end = 1, opening + 1
    while depth:
        depth += (source[end] == "{") - (source[end] == "}")
        end += 1
    return source[opening:end]


# --- 2. source differential against the v2 commit ---------------------------------------------
G9_LINES = [
    "    // PMF for enterprise joins: a WPA3-Enterprise AP requires it (plan G9). Off for every other",
    "    // join unless -itlwmwpa3 keeps it on, as before.",
    "    ic->ic_caps = AirportWCL::joinCapabilities(ic->ic_caps, IEEE80211_C_MFP, ic->ic_wpa3, enterprise);",
    "    // The auth bits macOS sends for an enterprise network, and whether PMF is on (plan G9).",
    "    if (enterprise)",
    "        itlWCLTrace('E', join.upperAuth, (ic->ic_caps & IEEE80211_C_MFP) ? 1 : 0, join.rsnLength);",
    "    ic->ic_caps = AirportWCL::joinCapabilities(ic->ic_caps, IEEE80211_C_MFP, ic->ic_wpa3, false);",
]
base_wcl = subprocess.run(["git", "-C", str(root), "show", f"{BASE}:AirportItlwm/WCL/WCL.cpp"], check=True,
                          capture_output=True, text=True).stdout
for signature in ("IOReturn AirportItlwmSkywalkInterface::startWCLJoin(AirportWCL::JoinRequest &join)",
                  "IOReturn AirportItlwmSkywalkInterface::leaveWCLNetwork()"):
    new_lines = body(wcl, signature).split("\n")
    added = [line for line in new_lines if line in G9_LINES]
    assert added, f"G9 lines missing from {signature}"
    assert [line for line in new_lines if line not in G9_LINES] == body(base_wcl, signature).split("\n"), \
        f"{signature} changed beyond the G9 lines"

# --- 1. net80211's candidate check and RSN choice -----------------------------------------------
match = body(node, "\nieee80211_match_bss(struct ieee80211com *ic, struct ieee80211_node *ni,")
rsn_start = match.index("    if (ic->ic_flags & IEEE80211_F_RSNON) {")
rsn_check = body(match[rsn_start:], "if (ic->ic_flags & IEEE80211_F_RSNON)")
choose = body(node, "\nieee80211_choose_rsnparams(struct ieee80211com *ic)")
allow_wpa3 = body(node, "\nieee80211_node_allow_wpa3(struct ieee80211com *ic,")

program = r'''
#include <WCL.hpp>
#include <cassert>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <initializer_list>
typedef uint8_t u_int8_t;
// Values from ieee80211_crypto.h, ieee80211_var.h, ieee80211_node.h and ieee80211.h.
enum ieee80211_cipher { IEEE80211_CIPHER_NONE = 0, IEEE80211_CIPHER_USEGROUP = 1, IEEE80211_CIPHER_WEP40 = 2,
    IEEE80211_CIPHER_TKIP = 4, IEEE80211_CIPHER_CCMP = 8, IEEE80211_CIPHER_WEP104 = 0x10, IEEE80211_CIPHER_BIP = 0x20 };
enum ieee80211_akm { IEEE80211_AKM_NONE = 0, IEEE80211_AKM_8021X = 1, IEEE80211_AKM_PSK = 2,
    IEEE80211_AKM_SHA256_8021X = 4, IEEE80211_AKM_SHA256_PSK = 8, IEEE80211_AKM_SAE = 0x10 };
enum { IEEE80211_PROTO_RSN = 1, IEEE80211_PROTO_WPA = 2 };
constexpr uint32_t IEEE80211_C_MFP = 0x00002000, IEEE80211_C_OTHER = 0x00000101;
constexpr uint32_t IEEE80211_F_RSNON = 0x00200000, IEEE80211_F_MFPR = 0x01000000, IEEE80211_F_PSK = 0x00008000;
constexpr int IEEE80211_NODE_ASSOCFAIL_WPA_PROTO = 0x40;
constexpr uint16_t IEEE80211_RSNCAP_MFPR = 0x0040, IEEE80211_RSNCAP_MFPC = 0x0080;
constexpr uint8_t IEEE80211_RSNXECAP_H2E = 0x20;
constexpr uint32_t IEEE80211_NODE_MFP = 0x8, IEEE80211_NODE_PMKID = 0x10;
constexpr int IEEE80211_PMKID_LEN = 16;
struct ieee80211_pmk { uint8_t pmk_pmkid[16]; };
struct ieee80211_node { uint32_t ni_rsnprotos, ni_rsnakms, ni_rsnciphers, ni_rsngroupcipher, ni_rsngroupmgmtcipher;
    uint16_t ni_rsncaps; uint8_t ni_rsnxecaps; uint32_t ni_flags; uint8_t ni_pmkid[16];
    enum ieee80211_cipher ni_rsncipher; };
struct ieee80211com { uint32_t ic_caps, ic_flags, ic_rsnprotos, ic_rsnakms, ic_rsnciphers; int ic_wpa3;
    int ic_sae_pt_valid; ieee80211_node *ic_bss; };
static ieee80211_pmk *ieee80211_pmksa_find(ieee80211com *, ieee80211_node *, const uint8_t *) { return nullptr; }
// 802.11r (docs/FAST-ROAMING.md) is off by default: its hook never picks an FT AKM, so the RSN choice runs on.
static int ieee80211_fr_choose(ieee80211com *, ieee80211_node *) { return 0; }
int ieee80211_node_allow_wpa3(struct ieee80211com *ic, const struct ieee80211_node *ni)
''' + allow_wpa3 + r'''
static int rsnCheck(ieee80211com *ic, ieee80211_node *ni) {
    int fail = 0;
''' + rsn_check + r'''
    return fail;
}
void ieee80211_choose_rsnparams(struct ieee80211com *ic)
''' + choose + r'''

// APs as the scan parses them. A 192-bit AP's AKM 12 and GCMP-256 parse as NONE.
struct Ap { const char *name; uint32_t akms, group, mgmt; uint16_t caps; uint8_t rsnx; };
static const Ap kWpa3EapOnly = {"WPA3-Enterprise only", IEEE80211_AKM_SHA256_8021X, IEEE80211_CIPHER_CCMP,
                                IEEE80211_CIPHER_BIP, IEEE80211_RSNCAP_MFPC | IEEE80211_RSNCAP_MFPR, 0};
static const Ap kWpa3EapTransition = {"WPA2/WPA3-Enterprise", IEEE80211_AKM_8021X | IEEE80211_AKM_SHA256_8021X,
                                      IEEE80211_CIPHER_CCMP, IEEE80211_CIPHER_BIP, IEEE80211_RSNCAP_MFPC, 0};
static const Ap kWpa2Eap = {"WPA2-Enterprise", IEEE80211_AKM_8021X, IEEE80211_CIPHER_CCMP, IEEE80211_CIPHER_NONE, 0, 0};
static const Ap kWpa3Eap192 = {"WPA3-Enterprise 192-bit", IEEE80211_AKM_NONE, IEEE80211_CIPHER_NONE,
                               IEEE80211_CIPHER_NONE, IEEE80211_RSNCAP_MFPC | IEEE80211_RSNCAP_MFPR, 0};
static const Ap kWpa2Psk = {"WPA2-Personal", IEEE80211_AKM_PSK, IEEE80211_CIPHER_CCMP, IEEE80211_CIPHER_NONE, 0, 0};
static const Ap kWpa2PskPmf = {"WPA2-Personal, PMF optional", IEEE80211_AKM_PSK | IEEE80211_AKM_SHA256_PSK,
                               IEEE80211_CIPHER_CCMP, IEEE80211_CIPHER_BIP, IEEE80211_RSNCAP_MFPC, 0};
static const Ap kWpa3Transition = {"WPA2/WPA3-Personal", IEEE80211_AKM_PSK | IEEE80211_AKM_SAE, IEEE80211_CIPHER_CCMP,
                                   IEEE80211_CIPHER_BIP, IEEE80211_RSNCAP_MFPC, IEEE80211_RSNXECAP_H2E};
static const Ap kWpa3Sae = {"WPA3-Personal only", IEEE80211_AKM_SAE, IEEE80211_CIPHER_CCMP, IEEE80211_CIPHER_BIP,
                            IEEE80211_RSNCAP_MFPC | IEEE80211_RSNCAP_MFPR, IEEE80211_RSNXECAP_H2E};

// The STA side of each join as startWCLJoin configures net80211: WPA2 protos, its AKMs, CCMP+TKIP.
enum Join { Personal, SAE, Enterprise, Open, Wep };
static void configure(ieee80211com &ic, Join join) {
    ic.ic_rsnprotos = IEEE80211_PROTO_RSN;
    ic.ic_rsnciphers = IEEE80211_CIPHER_CCMP | IEEE80211_CIPHER_TKIP;
    ic.ic_flags = (join == Open || join == Wep) ? 0 : IEEE80211_F_RSNON;
    ic.ic_rsnakms = join == Personal ? (IEEE80211_AKM_PSK | IEEE80211_AKM_SHA256_PSK) :
                    join == SAE ? IEEE80211_AKM_SAE :
                    (IEEE80211_AKM_8021X | IEEE80211_AKM_SHA256_8021X);
    if (join == Personal) ic.ic_flags |= IEEE80211_F_PSK;
    ic.ic_sae_pt_valid = join == SAE;
}
static int check(ieee80211com &ic, const Ap &ap, ieee80211_node &ni) {
    ni = {};
    ni.ni_rsnprotos = IEEE80211_PROTO_RSN; ni.ni_rsnakms = ap.akms; ni.ni_rsnciphers = IEEE80211_CIPHER_CCMP;
    ni.ni_rsngroupcipher = ap.group; ni.ni_rsngroupmgmtcipher = ap.mgmt; ni.ni_rsncaps = ap.caps;
    ni.ni_rsnxecaps = ap.rsnx;
    ic.ic_bss = &ni;
    int fail = rsnCheck(&ic, &ni);
    if (!fail) ieee80211_choose_rsnparams(&ic);
    return fail;
}
// The join as it ran before G9: caps from attach (PMF only with -itlwmwpa3), never touched by a join.
static uint32_t attachCaps(bool wpa3) { return IEEE80211_C_OTHER | (wpa3 ? IEEE80211_C_MFP : 0); }

int main() {
    const Ap *aps[] = {&kWpa3EapOnly, &kWpa3EapTransition, &kWpa2Eap, &kWpa3Eap192, &kWpa2Psk, &kWpa2PskPmf,
                       &kWpa3Transition, &kWpa3Sae};
    ieee80211_node ni, before;
    int rows = 0;
    for (bool wpa3 : {false, true})
        for (Join join : {Personal, SAE, Enterprise, Open, Wep})
            for (bool afterEnterprise : {false, true})
                for (const Ap *ap : aps) {
                    // Old behaviour.
                    ieee80211com old = {}; old.ic_wpa3 = wpa3; old.ic_caps = attachCaps(wpa3); configure(old, join);
                    int oldFail = check(old, *ap, before);
                    // New: the capabilities a previous enterprise join (or leave) left, then this join's.
                    ieee80211com ic = {}; ic.ic_wpa3 = wpa3; ic.ic_caps = attachCaps(wpa3);
                    if (afterEnterprise)
                        ic.ic_caps = AirportWCL::joinCapabilities(ic.ic_caps, IEEE80211_C_MFP, wpa3, true);
                    ic.ic_caps = AirportWCL::joinCapabilities(ic.ic_caps, IEEE80211_C_MFP, wpa3, join == Enterprise);
                    configure(ic, join);
                    int fail = check(ic, *ap, ni);
                    ++rows;
                    if (join != Enterprise || wpa3) {
                        // Everything but an enterprise join without -itlwmwpa3: exactly as before.
                        assert(ic.ic_caps == old.ic_caps);
                        assert(fail == oldFail);
                        assert(fail || (ni.ni_rsnakms == before.ni_rsnakms && ni.ni_flags == before.ni_flags));
                        continue;
                    }
                    assert(ic.ic_caps == (attachCaps(false) | IEEE80211_C_MFP));
                    if (ap == &kWpa3EapOnly) {
                        assert(oldFail == IEEE80211_NODE_ASSOCFAIL_WPA_PROTO && "refused before G9");
                        assert(!fail && ni.ni_rsnakms == IEEE80211_AKM_SHA256_8021X && (ni.ni_flags & IEEE80211_NODE_MFP));
                    } else if (ap == &kWpa3EapTransition) {
                        assert(!oldFail && !fail);
                        assert(before.ni_rsnakms == IEEE80211_AKM_SHA256_8021X && !(before.ni_flags & IEEE80211_NODE_MFP)
                               && "before: SHA256-802.1X without PMF");
                        assert(ni.ni_rsnakms == IEEE80211_AKM_SHA256_8021X && (ni.ni_flags & IEEE80211_NODE_MFP));
                    } else if (ap == &kWpa2Eap) {
                        assert(!oldFail && !fail && ni.ni_rsnakms == IEEE80211_AKM_8021X && !(ni.ni_flags & IEEE80211_NODE_MFP));
                    } else if (ap == &kWpa3Eap192) {
                        assert(oldFail && fail && "192-bit mode is not supported");
                    } else {
                        // Personal APs never matched an enterprise join; they still don't.
                        assert(oldFail && fail);
                    }
                }
    // Leaving a network (leaveWCLNetwork) drops the capability again without -itlwmwpa3.
    uint32_t caps = AirportWCL::joinCapabilities(attachCaps(false), IEEE80211_C_MFP, false, true);
    assert(AirportWCL::joinCapabilities(caps, IEEE80211_C_MFP, false, false) == attachCaps(false));
    assert(AirportWCL::joinCapabilities(attachCaps(true), IEEE80211_C_MFP, true, false) == attachCaps(true));
    printf("enterprise_pmf: %d joins; personal/SAE/open/WEP identical to before (also after an enterprise join, "
           "with and without -itlwmwpa3); WPA3-Enterprise-only now joins with SHA256-802.1X + PMF; 192-bit still refused\n",
           rows);
    return 0;
}
'''

with tempfile.TemporaryDirectory(prefix="enterprise-pmf-") as directory:
    cpp = Path(directory) / "pmf.cpp"
    exe = Path(directory) / "pmf"
    cpp.write_text(program)
    subprocess.run(["xcrun", "clang++", "-std=c++17", "-Wno-unused-function", "-I" + str(root / "AirportItlwm" / "WCL"),
                    "-fsanitize=address,undefined", str(cpp), "-o", str(exe)], check=True)
    subprocess.run([str(exe)], check=True)
