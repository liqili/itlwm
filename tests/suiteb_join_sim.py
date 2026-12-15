#!/usr/bin/env python3
"""End-to-end host simulation of a WPA3-Enterprise 192-bit (Suite-B) join (docs/WPA2-ENTERPRISE-PLAN.md
G10), against an access point written independently in tests/suiteb_ap.py.

The station is the driver's own code, compiled on the host:
- whole files: itl80211/openbsd/net80211/ieee80211_suiteb.c, include/SuiteB.hpp, EAPOLMsg1Stash.hpp,
  AirportItlwm/WCL/WCL.hpp, and the kernel's crypto/aes.c, sha2.c and key_wrap.c (the AES, SHA-384 and
  key unwrap the kext runs);
- cut from the sources at test time, so they cannot drift:
  ieee80211_input.c   parse_rsn_cipher/akm/body, parse_rsn, get_hdrlen, the data and management
                      receive protection blocks of ieee80211_inputm;
  ieee80211_node.c    the RSN check of match_bss, choose_rsnparams;
  ieee80211_output.c  add_rsn_body, add_rsn;
  ieee80211_crypto.c  set_key, delete_key, get_txkey, get_rxkey, encrypt, decrypt, pmksa_add/find;
  ieee80211_pae_input.c  eapol_key_input up to the Suite-B hook, eapol_rx_note up to its hook,
                      must_update_group_key;
  ieee80211_pae_output.c get_eapol_key;  ieee80211_ioctl.c setwpaparms, disable_rsn;
  WCL.cpp             startWCLJoin's security setup (classify, Suite-B, PMF, wpaparams, configure, the
                      join-PMK cache), leaveWCLNetwork's security teardown, installWCLKey and
                      installWCLSuiteBKey;
  the structs and constants (ieee80211_key, eapol_key, rsnparams, wpaparams, apple80211_key, every
  IEEE80211_*/EAPOL_*/APPLE80211_* value) from the kernel headers.
Stubs are only the edges: mbufs (a small MLEN so payloads span chains), the clock, the send queue, the
management-frame sender, the state machine, and the probe-response copy of the RSN fields.

The access point (tests/suiteb_ap.py) shares no code with the station: AES-256, GCM/GMAC, key wrap,
the KDF and every frame format are its own, checked against published vectors first.

Scenarios: the happy path (64-byte MSK; 48-byte PMK; WCL join via decodeJoin), Message 1 before the PMK
(G5), a late PMK, a wrong PMK, a tampered MIC (Message 3 and group Message 1), a downgraded RSN element
in Message 3 (and a second RSN element offering CCMP), a Message 3 retransmission (no key reinstall),
group rekey, GCMP-256 data both ways with replays and forgeries, BIP-GMAC-256 and GCMP-protected
deauthentications (accepted; forged, replayed and unprotected ones dropped), a card without Suite-B (the
Sonoma/Ventura code and a WCL join macOS did not mark as 192-bit) refusing the AP cleanly, and
leave/rejoin with the state cleared.

  python3 tests/suiteb_join_sim.py             run the simulation
  python3 tests/suiteb_join_sim.py --mutants   also break Suite-B pieces one at a time; each must fail
"""
from pathlib import Path
import os
import re
import struct
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
import suiteb_ap as ap  # noqa: E402

root = Path(__file__).resolve().parents[1]
NET = root / "itl80211/openbsd/net80211"
CRYPTO = root / "itl80211/openbsd/crypto"


def read(path):
    return (root / path).read_text()


def body(source, signature):
    opening = source.index("{", source.index(signature))
    depth, end = 1, opening + 1
    while depth:
        depth += (source[end] == "{") - (source[end] == "}")
        end += 1
    return source[opening:end]


def between(source, start, end, include_end=True):
    i = source.index(start)
    j = source.index(end, i)
    return source[i:j + (len(end) if include_end else 0)]


# ---- the sources ---------------------------------------------------------------------------------

def load_sources(mutate=None):
    src = {
        "input": read("itl80211/openbsd/net80211/ieee80211_input.c"),
        "node": read("itl80211/openbsd/net80211/ieee80211_node.c"),
        "output": read("itl80211/openbsd/net80211/ieee80211_output.c"),
        "crypto": read("itl80211/openbsd/net80211/ieee80211_crypto.c"),
        "pae": read("itl80211/openbsd/net80211/ieee80211_pae_input.c"),
        "pae_out": read("itl80211/openbsd/net80211/ieee80211_pae_output.c"),
        "ioctl": read("itl80211/openbsd/net80211/ieee80211_ioctl.c"),
        "wcl": read("AirportItlwm/WCL/WCL.cpp"),
        "suiteb": read("itl80211/openbsd/net80211/ieee80211_suiteb.c"),
        "suiteb_hpp": read("include/SuiteB.hpp"),
        "wcl_hpp": read("AirportItlwm/WCL/WCL.hpp"),
    }
    if mutate:
        key, old, new = MUTANTS[mutate]
        assert src[key].count(old) == 1, (mutate, src[key].count(old))
        src[key] = src[key].replace(old, new)
    return src


# One Suite-B piece broken at a time; the simulation must fail on each (--mutants).
MUTANTS = {
    "kdf-label": ("suiteb_hpp", '"Pairwise key expansion"), 22,', '"Pairwise key expansioN"), 22,'),
    "mic-length": ("suiteb_hpp", "    memcpy(mic, h, kMicLen);\n", "    memcpy(mic, h, kMicLen - 1);\n"),
    "gcmp-aad": ("suiteb_hpp", "    uint8_t fc1 = uint8_t(wh[1] & ~(kFc1Retry | kFc1PwrMgt | kFc1MoreData));",
                 "    uint8_t fc1 = uint8_t(wh[1] & ~(kFc1PwrMgt | kFc1MoreData));"),
    "bip-aad": ("suiteb_hpp", "    aad[1] = uint8_t(wh[1] & ~(kFc1Retry | kFc1PwrMgt | kFc1MoreData));",
                "    aad[1] = uint8_t(wh[1] & ~(kFc1PwrMgt | kFc1MoreData));"),
    "no-rsn-check": ("suiteb", "    if (ni->ni_rsnie == NULL || parsed.rsn1[1] != ni->ni_rsnie[1] ||\n"
                     "        memcmp(parsed.rsn1, ni->ni_rsnie, 2 + parsed.rsn1[1]) != 0) {",
                     "    if (ni->ni_rsnie == NULL) {"),
    "pmk-slot": ("suiteb", "    memcpy(suiteb.pmk, key, SuiteB::kPmkLen);", "    memcpy(suiteb.pmk, key, 32);"),
    "gcmp-replay": ("suiteb", "    if (pn <= *prsc) {", "    if (pn < *prsc) {"),
    "bip-replay": ("suiteb", "    if (ipn <= k->k_mgmt_rsc) {", "    if (ipn < k->k_mgmt_rsc) {"),
    "stash": ("suiteb", "    if (suitebStash.take(ni->ni_macaddr, uptimeMs(), &bytes, &frameLength)) {",
              "    if (false && suitebStash.take(ni->ni_macaddr, uptimeMs(), &bytes, &frameLength)) {"),
    "akm-parse": ("suiteb", "        selector[3] == SuiteB::kAkmSuiteB192)", "        selector[3] == 8)"),
    "leave-clear": ("wcl", "    ic->ic_wcl_enterprise = false;\n    ieee80211_suiteb_configure(ic, 0);   // plan G10\n"
                    "    ic->ic_caps = AirportWCL::joinCapabilities(ic->ic_caps, IEEE80211_C_MFP, ic->ic_wpa3, false);",
                    "    ic->ic_wcl_enterprise = false;\n"
                    "    ic->ic_caps = AirportWCL::joinCapabilities(ic->ic_caps, IEEE80211_C_MFP, ic->ic_wpa3, false);"),
}


HEADERS = ["ieee80211.h", "ieee80211_crypto.h", "ieee80211_node.h", "ieee80211_var.h", "ieee80211_priv.h",
           "ieee80211_proto.h", "ieee80211_ioctl.h"]
PREFIXES = ("IEEE80211_", "EAPOL_", "LE_", "BE_", "APPLE80211_", "MICROSOFT_OUI")
OWN = {"IEEE80211_SEND_MGMT", "IEEE80211_STA_ONLY", "IEEE80211_SUITEB_CIPHER", "IEEE80211_SUITEB_AKM",
       "IEEE80211_SUITEB_MGMT_OK", "IEEE80211_SUITEB_MATCH", "IEEE80211_SUITEB_CHOOSE",
       "IEEE80211_SUITEB_ADD_RSN", "IEEE80211_SUITEB_KEYLEN", "IEEE80211_SUITEB_SET_KEY",
       "IEEE80211_SUITEB_DELETE_KEY", "IEEE80211_SUITEB_ENCRYPT", "IEEE80211_SUITEB_DECRYPT",
       "IEEE80211_SUITEB_RXKEY", "IEEE80211_SUITEB_EAPOL", "IEEE80211_SUITEB_RX_NOTE"}
TYPED_ENUMS = ("ieee80211_cipher", "ieee80211_akm", "ieee80211_state")


def harvest(code):
    """Every IEEE80211_/EAPOL_/... constant and macro the code uses, as the kernel headers define them."""
    texts = [(NET / h).read_text() for h in HEADERS] + [read("include/Airport/apple80211_var.h")]
    defs, typed = {}, set()
    enums = []
    for name in TYPED_ENUMS:
        block = re.search(r"enum %s \{.*?\};" % name, (NET / "ieee80211_crypto.h").read_text() + "\n" +
                          (NET / "ieee80211_proto.h").read_text(), re.S).group(0)
        enums.append(block)
        typed |= set(re.findall(r"^\s*(\w+)", block[block.index("{") + 1:], re.M))
    rsna = re.search(r"enum \{\s*RSNA_SUPP_INITIALIZE.*?\};", (NET / "ieee80211_node.h").read_text(), re.S).group(0)
    enums.append(rsna)
    for text in texts:
        for m in re.finditer(r"^#define[ \t]+(\w+)(\([^)]*\))?[ \t]*((?:[^\n]*\\\n)*[^\n]*)", text, re.M):
            if m.group(1) not in defs:
                value = re.sub(r"/\*.*?\*/", "", m.group(3).replace("\\\n", " "), flags=re.S).strip()
                defs[m.group(1)] = (m.group(2) or "", value)
        for m in re.finditer(r"^\s*((?:IEEE80211|APPLE80211)_\w+)\s*=\s*([^,/\n]+)", text, re.M):
            if m.group(1) not in defs and m.group(1) not in typed:
                defs[m.group(1)] = ("", "(" + m.group(2).strip() + ")")
    out, seen = [], set()
    pending = set(re.findall(r"\b((?:%s)\w*)" % "|".join(PREFIXES), code))
    while pending:
        name = pending.pop()
        if name in seen or name in OWN or name in typed:
            continue
        seen.add(name)
        if name not in defs:
            continue
        args, value = defs[name]
        out.append("#define %s%s %s" % (name, args, value))
        pending |= set(re.findall(r"\b((?:%s)\w*)" % "|".join(PREFIXES), value))
    return "\n".join(enums) + "\n" + "\n".join(sorted(out)) + "\n"


def struct_text(text, name):
    m = re.search(r"struct %s\s*\{" % name, text)
    assert m, name
    end = text.index("}", m.end())
    while True:   # nested braces are not used in these structs; ensure the closing `};`
        if text[end + 1:end + 2] in (";", " "):
            break
        end = text.index("}", end + 1)
    tail = text[end:text.index(";", end) + 1]
    return text[m.start():end] + tail


def build_station(src, wcl=True):
    p = src
    # ---- net80211 pieces ----
    parse_cipher = "enum ieee80211_cipher\nieee80211_parse_rsn_cipher(const u_int8_t selector[4])\n" + \
        body(p["input"], "\nieee80211_parse_rsn_cipher(const u_int8_t selector[4])")
    parse_akm = "enum ieee80211_akm\nieee80211_parse_rsn_akm(const u_int8_t selector[4])\n" + \
        body(p["input"], "\nieee80211_parse_rsn_akm(const u_int8_t selector[4])")
    parse_body = "int\nieee80211_parse_rsn_body(struct ieee80211com *ic, const u_int8_t *frm,\n u_int len, struct ieee80211_rsnparams *rsn)\n" + \
        body(p["input"], "\nieee80211_parse_rsn_body(struct ieee80211com *ic, const u_int8_t *frm,")
    parse_rsn = "int\nieee80211_parse_rsn(struct ieee80211com *ic, const u_int8_t *frm,\n struct ieee80211_rsnparams *rsn)\n" + \
        body(p["input"], "\nieee80211_parse_rsn(struct ieee80211com *ic, const u_int8_t *frm,")
    get_hdrlen = "u_int\nieee80211_get_hdrlen(const struct ieee80211_frame *wh)\n" + \
        body(p["input"], "\nieee80211_get_hdrlen(const struct ieee80211_frame *wh)")
    data_rx = between(p["input"], "            if ((ic->ic_flags & IEEE80211_F_WEPON) ||\n",
                      "                /* frame encrypted but protection off for Rx */\n"
                      "                ic->ic_stats.is_rx_nowep++;\n                goto out;\n            }\n")
    mgmt_rx = between(p["input"], "            if (ni->ni_flags & IEEE80211_NODE_RXMGMTPROT) {\n",
                      "                /* encrypted but MMPDU Rx protection off for TA */\n                goto out;\n            }\n")
    match = body(p["node"], "\nieee80211_match_bss(struct ieee80211com *ic, struct ieee80211_node *ni,")
    rsn_start = match.index("    IEEE80211_SUITEB_MATCH(ic, ni, fail) if (ic->ic_flags & IEEE80211_F_RSNON) {")
    rsn_check = match[rsn_start:rsn_start + len("    IEEE80211_SUITEB_MATCH(ic, ni, fail) if (ic->ic_flags & IEEE80211_F_RSNON) ")] + \
        body(match[rsn_start:], "if (ic->ic_flags & IEEE80211_F_RSNON)")
    choose = "void\nieee80211_choose_rsnparams(struct ieee80211com *ic)\n" + \
        body(p["node"], "\nieee80211_choose_rsnparams(struct ieee80211com *ic)")
    add_rsn_body = "u_int8_t *\nieee80211_add_rsn_body(u_int8_t *frm, struct ieee80211com *ic,\n const struct ieee80211_node *ni, int wpa)\n" + \
        body(p["output"], "\nieee80211_add_rsn_body(u_int8_t *frm, struct ieee80211com *ic,")
    add_rsn = "u_int8_t *\nieee80211_add_rsn(u_int8_t *frm, struct ieee80211com *ic,\n const struct ieee80211_node *ni)\n" + \
        body(p["output"], "\nieee80211_add_rsn(u_int8_t *frm, struct ieee80211com *ic,")
    crypto_fns = ""
    for sig, decl in [
        ("\nieee80211_set_key(struct ieee80211com *ic, struct ieee80211_node *ni,",
         "int\nieee80211_set_key(struct ieee80211com *ic, struct ieee80211_node *ni, struct ieee80211_key *k)\n"),
        ("\nieee80211_delete_key(struct ieee80211com *ic, struct ieee80211_node *ni,",
         "void\nieee80211_delete_key(struct ieee80211com *ic, struct ieee80211_node *ni, struct ieee80211_key *k)\n"),
        ("\nieee80211_get_txkey(struct ieee80211com *ic, const struct ieee80211_frame *wh,",
         "struct ieee80211_key *\nieee80211_get_txkey(struct ieee80211com *ic, const struct ieee80211_frame *wh, struct ieee80211_node *ni)\n"),
        ("\nieee80211_get_rxkey(struct ieee80211com *ic, mbuf_t m,",
         "struct ieee80211_key *\nieee80211_get_rxkey(struct ieee80211com *ic, mbuf_t m, struct ieee80211_node *ni)\n"),
        ("\nieee80211_encrypt(struct ieee80211com *ic, mbuf_t m0,",
         "mbuf_t\nieee80211_encrypt(struct ieee80211com *ic, mbuf_t m0, struct ieee80211_key *k)\n"),
        ("\nieee80211_decrypt(struct ieee80211com *ic, mbuf_t m0,",
         "mbuf_t\nieee80211_decrypt(struct ieee80211com *ic, mbuf_t m0, struct ieee80211_node *ni)\n"),
        ("\nieee80211_pmksa_add(struct ieee80211com *ic, enum ieee80211_akm akm,",
         "struct ieee80211_pmk *\nieee80211_pmksa_add(struct ieee80211com *ic, enum ieee80211_akm akm, const u_int8_t *macaddr, const u_int8_t *key, u_int32_t lifetime)\n"),
        ("\nieee80211_pmksa_find(struct ieee80211com *ic, struct ieee80211_node *ni,",
         "struct ieee80211_pmk *\nieee80211_pmksa_find(struct ieee80211com *ic, struct ieee80211_node *ni, const u_int8_t *pmkid)\n"),
    ]:
        crypto_fns += decl + body(p["crypto"], sig) + "\n\n"
    eapol_input = body(p["pae"], "\nieee80211_eapol_key_input(struct ieee80211com *ic, mbuf_t m,")
    hook = "    ic->ic_stats.is_rx_eapol_key++; IEEE80211_SUITEB_EAPOL(ic, m, ni)\n"
    eapol_input = eapol_input[:eapol_input.index(hook) + len(hook)] + \
        "    ++simLegacyEapol;    /* the pre-G10 handlers: never reached in a Suite-B join */\ndone:\n    mbuf_freem(m);\n}\n"
    eapol_input = "void\nieee80211_eapol_key_input(struct ieee80211com *ic, mbuf_t m, struct ieee80211_node *ni)\n" + eapol_input
    rx_note = body(p["pae"], "\nieee80211_eapol_rx_note(struct ieee80211com *ic, struct ieee80211_node *ni, mbuf_t m)")
    note_hook = "\tIEEE80211_SUITEB_RX_NOTE(ic, ni, m)\n"
    rx_note = "void\nieee80211_eapol_rx_note(struct ieee80211com *ic, struct ieee80211_node *ni, mbuf_t m)\n" + \
        rx_note[:rx_note.index(note_hook) + len(note_hook)] + "\t(void)pmk; (void)next;\n\t++simLegacyRxNote;\n}\n"
    must_update = "int\nieee80211_must_update_group_key(struct ieee80211_key *k, const uint8_t *gtk, int len)\n" + \
        body(p["pae"], "\nieee80211_must_update_group_key(struct ieee80211_key *k, const uint8_t *gtk,")
    get_eapol_key = "mbuf_t\nieee80211_get_eapol_key(int flags, int type, u_int pktlen)\n" + \
        body(p["pae_out"], "\nieee80211_get_eapol_key(int flags, int type, u_int pktlen)")
    setwpaparms = "int\nieee80211_ioctl_setwpaparms(struct ieee80211com *ic, const struct ieee80211_wpaparams *wpa)\n" + \
        body(p["ioctl"], "\nieee80211_ioctl_setwpaparms(struct ieee80211com *ic,")
    disable_rsn = "void\nieee80211_disable_rsn(struct ieee80211com *ic)\n" + \
        body(p["ioctl"], "\nieee80211_disable_rsn(struct ieee80211com *ic)")

    # ---- WCL pieces ----
    w = p["wcl"]
    join_head = between(w, "    auto auth = AirportWCL::classifyLegacyAuth(join);\n",
                        "    bool supported = auth != AirportWCL::LegacyAuth::Invalid;\n")
    # Master's 802.11r reset (ieee80211_fr_join_reset) sits inside this block; it is kept and stubbed below.
    join_security = between(w, "    ieee80211_disable_rsn(ic);\n    ieee80211_disable_wep(ic);\n    explicit_bzero(ic->ic_psk, sizeof(ic->ic_psk));\n    clearWCLPMKSA();\n    ieee80211_fr_join_reset(ic);\n    ic->ic_flags &= ~(IEEE80211_F_AUTO_JOIN | IEEE80211_F_PSK);\n",
                            "        if (sae) {\n            /* Derive the token", include_end=False)
    join_cache = between(w, "        } else if (!suiteB && join.keyLength == IEEE80211_PMK_LEN) {\n",
                         "    } else if (auth == AirportWCL::LegacyAuth::Wep) {\n", include_end=False)
    join_cache = join_cache.replace("        } else if (!suiteB", "        if (!suiteB", 1)
    leave = body(w, "IOReturn AirportItlwmSkywalkInterface::leaveWCLNetwork()")
    leave_security = between(leave, "    ieee80211_disable_rsn(ic);\n",
                             "    ic->ic_flags &= ~(IEEE80211_F_PSK | IEEE80211_F_DESBSSID);\n")
    install = body(w, "IOReturn AirportItlwmSkywalkInterface::installWCLKey(apple80211_key *key)")
    install_suiteb = body(w, "IOReturn AirportItlwmSkywalkInterface::installWCLSuiteBKey(apple80211_key *key)")

    apple_key = struct_text(read("include/Airport/apple80211_var.h"), "apple80211_key").replace("uint  ", "unsigned  ")
    structs = "\n".join([
        struct_text((NET / "ieee80211.h").read_text(), "ieee80211_frame"),
        struct_text((NET / "ieee80211.h").read_text(), "ieee80211_qosframe"),
        struct_text((NET / "ieee80211.h").read_text(), "ieee80211_qosframe_addr4"),
        struct_text((NET / "ieee80211.h").read_text(), "ieee80211_eapol_key"),
        struct_text((NET / "ieee80211_crypto.h").read_text(), "ieee80211_key"),
        struct_text((NET / "ieee80211_crypto.h").read_text(), "ieee80211_pmk"),
        struct_text((NET / "ieee80211_priv.h").read_text(), "ieee80211_rsnparams"),
        struct_text((NET / "ieee80211_ioctl.h").read_text(), "ieee80211_wpaparams"),
        apple_key,
    ])
    inlines = ""
    for name in ("ieee80211_has_seq", "ieee80211_has_addr4", "ieee80211_has_qos", "ieee80211_has_htc",
                 "ieee80211_get_qos"):
        text = (NET / "ieee80211.h").read_text()
        i = text.index("\n" + name + "(")
        start = text.rindex("static __inline", 0, i)
        inlines += text[start:i] + "\n" + name + body(text[i:], name + "(")[0:0] + \
            text[i + 1 + len(name):text.index("{", i)] + body(text[i:], name + "(") + "\n"

    code = "\n".join([structs, inlines, parse_cipher, parse_akm, parse_body, parse_rsn, get_hdrlen, data_rx, mgmt_rx,
                      rsn_check, choose, add_rsn_body, add_rsn, crypto_fns, eapol_input, rx_note, must_update,
                      get_eapol_key, setwpaparms, disable_rsn, join_head, join_security, join_cache,
                      leave_security, install, install_suiteb, p["suiteb"]])
    constants = harvest(code + HARNESS)
    return HARNESS.format(
        constants=constants, structs=structs, inlines=inlines,
        net80211="\n\n".join([parse_cipher, parse_akm, parse_body, parse_rsn, get_hdrlen, choose, add_rsn_body,
                              add_rsn, crypto_fns, eapol_input, rx_note, must_update, get_eapol_key,
                              setwpaparms, disable_rsn]),
        rsn_check=rsn_check, data_rx=data_rx, mgmt_rx=mgmt_rx, join_head=join_head,
        join_security=join_security, join_cache=join_cache, leave_security=leave_security,
        install=install, install_suiteb=install_suiteb if wcl else "{ return kIOReturnUnsupported; }",
        suiteb_path=str(NET / "ieee80211_suiteb.c"),
    ).replace("@@", "{").replace("$$", "}")


# The station. Doubled braces are literal; {name} is filled in. @@ and $$ are { and } in Python-built text.
HARNESS = r'''
// ---- host shims (the kernel KPIs the cut code calls) ----
#include <cassert>
#include <cerrno>
#include <cstdarg>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>
#include <sys/types.h>
#include <sys/param.h>
#include <sys/queue.h>
#include <arpa/inet.h>
#include <net/ethernet.h>
#include <libkern/OSByteOrder.h>
#include <initializer_list>

#define IEEE80211_STA_ONLY 1
#define NBPFILTER 0
#define __packed __attribute__((__packed__))
#define letoh16(x) OSSwapLittleToHostInt16(x)
#define htole16(x) OSSwapHostToLittleInt16(x)
#define htobe64(x) OSSwapHostToBigInt64(x)
#define _KASSERT(x) assert(x)
#define DPRINTF(x)
#define XYLog(...) ((void)0)
#define DebugLog(...) ((void)0)
#define ether_sprintf(x) ""
#define panic(...) (fprintf(stderr, "panic: " __VA_ARGS__), abort())
#define explicit_bzero(p, n) memset((p), 0, (n))
#define timingsafe_bcmp simTimingsafeBcmp
static int simTimingsafeBcmp(const void *a, const void *b, size_t n)
{{ const uint8_t *x = (const uint8_t *)a, *y = (const uint8_t *)b; uint8_t d = 0;
   for (size_t i = 0; i < n; ++i) d |= x[i] ^ y[i]; return d != 0; }}
static long simAllocs = 0;
static void *simMalloc(size_t n) {{ ++simAllocs; return calloc(1, n); }}
static void simFree(void *p) {{ if (p) {{ --simAllocs; free(p); }} }}
#define malloc(size, type, flags) simMalloc(size)
#define free(p) simFree(p)
template <class A, class B> static inline auto min(A a, B b) -> decltype(a < b ? a : b) {{ return a < b ? a : b; }}
typedef int IOReturn;
enum {{ kIOReturnSuccess = 0, kIOReturnError = 0x2bc, kIOReturnNoMemory = 0x2bd, kIOReturnBadArgument = 0x2c2,
       kIOReturnUnsupported = 0x2c7, kIOReturnNotReady = 0x2d8, kIOReturnBusy = 0x2d5 }};
#define ENETRESET 52
#define LINK_STATE_UP 4
#define IFF_DEBUG 0x4
#define IFNAMSIZ 16

// ---- the clock ----
static uint64_t simNowMs = 100000;
static void clock_get_uptime(uint64_t *t) {{ *t = simNowMs * 1000000; }}
static void absolutetime_to_nanoseconds(uint64_t t, uint64_t *ns) {{ *ns = t; }}

// ---- mbufs: a small MLEN so frames span chains, as they do in the kernel ----
enum {{ MBUF_DONTWAIT = 1, MBUF_WAITOK = 0, MT_DATA = 1, MBUF_EXT = 1, MBUF_PKTHDR = 2 }};
static const size_t kMLen = 104, kMHLen = 80, kMinClSize = kMHLen + kMLen, kLead = 64;
#define MCLBYTES 2048
struct mbuf {{ mbuf *next; uint8_t *buf; size_t cap; uint8_t *data; size_t len; size_t pktlen; int flags; int type; }};
typedef mbuf *mbuf_t;
typedef int errno_t;
static long simMbufs = 0;
static mbuf_t simNew(bool hdr) {{
    mbuf_t m = (mbuf_t)(calloc)(1, sizeof(mbuf)); ++simMbufs;
    m->cap = (hdr ? kMHLen : kMLen) + kLead; m->buf = (uint8_t *)calloc(1, m->cap + kLead);
    m->data = m->buf + kLead; m->len = 0; m->flags = hdr ? MBUF_PKTHDR : 0; m->type = MT_DATA; return m;
}}
static size_t mbuf_get_mhlen(void) {{ return kMHLen; }}
static size_t mbuf_get_mlen(void) {{ return kMLen; }}
static size_t mbuf_get_minclsize(void) {{ return kMinClSize; }}
static errno_t mbuf_get(int, int, mbuf_t *m) {{ *m = simNew(false); (*m)->len = kMLen; return 0; }}
static errno_t mbuf_gethdr(int, int, mbuf_t *m) {{ *m = simNew(true); (*m)->len = kMHLen; return 0; }}
static errno_t mbuf_mclget(int, int, mbuf_t *m) {{
    (free)((*m)->buf); (*m)->cap = MCLBYTES; (*m)->buf = (uint8_t *)calloc(1, MCLBYTES + kLead);
    (*m)->data = (*m)->buf + kLead; (*m)->flags |= MBUF_EXT; return 0;
}}
static void *mbuf_data(mbuf_t m) {{ return m->data; }}
static errno_t mbuf_setdata(mbuf_t m, void *d, size_t len) {{ m->data = (uint8_t *)d; m->len = len; return 0; }}
static size_t mbuf_len(mbuf_t m) {{ return m->len; }}
static void mbuf_setlen(mbuf_t m, size_t len) {{ assert(m->data + len <= m->buf + kLead + m->cap); m->len = len; }}
static size_t mbuf_pkthdr_len(mbuf_t m) {{ return m->pktlen; }}
static void mbuf_pkthdr_setlen(mbuf_t m, size_t len) {{ m->pktlen = len; }}
static int mbuf_flags(mbuf_t m) {{ return m->flags; }}
static int mbuf_type(mbuf_t m) {{ return m->type; }}
static mbuf_t mbuf_next(mbuf_t m) {{ return m->next; }}
static errno_t mbuf_setnext(mbuf_t m, mbuf_t n) {{ m->next = n; return 0; }}
static size_t mbuf_trailingspace(mbuf_t m) {{ return (size_t)((m->buf + kLead + m->cap) - (m->data + m->len)); }}
static mbuf_t mbuf_free(mbuf_t m) {{ mbuf_t n = m->next; (free)(m->buf); (free)(m); --simMbufs; return n; }}
static void mbuf_freem(mbuf_t m) {{ while (m) m = mbuf_free(m); }}
static int m_dup_pkthdr(mbuf_t n, mbuf_t m, int) {{ n->pktlen = m->pktlen; n->flags |= MBUF_PKTHDR; return 0; }}
static errno_t mbuf_copydata(mbuf_t m, size_t off, size_t len, void *out) {{
    uint8_t *o = (uint8_t *)out;
    for (; m && off >= m->len; m = m->next) off -= m->len;
    while (len) {{ if (!m) return EINVAL; size_t n = min(len, m->len - off); memcpy(o, m->data + off, n);
        o += n; len -= n; off = 0; m = m->next; }}
    return 0;
}}
static void mbuf_adj(mbuf_t m, int len) {{
    if (len >= 0) {{ size_t left = (size_t)len; m->pktlen -= left;
        for (mbuf_t n = m; n && left; n = n->next) {{ size_t k = min(left, n->len); n->data += k; n->len -= k; left -= k; }}
    }} else {{ size_t total = 0, keep = m->pktlen - (size_t)(-len); m->pktlen = keep;
        for (mbuf_t n = m; n; n = n->next) {{ if (total + n->len > keep) n->len = keep > total ? keep - total : 0; total += n->len; }}
    }}
}}
static errno_t mbuf_pullup(mbuf_t *mp, size_t len) {{
    mbuf_t m = *mp; if (m->pktlen < len) {{ mbuf_freem(m); *mp = NULL; return EINVAL; }}
    if (m->len >= len) return 0;
    std::vector<uint8_t> all(m->pktlen); mbuf_copydata(m, 0, m->pktlen, all.data());
    mbuf_t n = simNew(true); mbuf_mclget(0, 0, &n); memcpy(n->data, all.data(), all.size());
    n->len = n->pktlen = all.size(); mbuf_freem(m); *mp = n; return 0;
}}
static errno_t mbuf_prepend(mbuf_t *mp, size_t len, int) {{
    mbuf_t m = *mp; if ((size_t)(m->data - m->buf) >= len) {{ m->data -= len; m->len += len; m->pktlen += len; return 0; }}
    mbuf_t n = simNew(true); n->len = len; n->pktlen = m->pktlen + len; n->next = m; m->flags &= ~MBUF_PKTHDR; *mp = n; return 0;
}}
#define mtod(m, t) ((t)mbuf_data(m))
static mbuf_t simChain(const std::vector<uint8_t> &bytes, size_t piece) {{
    mbuf_t head = NULL, tail = NULL; size_t off = 0;
    do {{ mbuf_t m = simNew(head == NULL); mbuf_mclget(0, 0, &m);
        size_t n = piece ? min(piece, bytes.size() - off) : bytes.size() - off;
        memcpy(m->data, bytes.data() + off, n); m->len = n; off += n;
        if (!head) head = m; else tail->next = m; tail = m; }} while (off < bytes.size());
    head->pktlen = bytes.size(); return head;
}}
static std::vector<uint8_t> simFlat(mbuf_t m) {{
    std::vector<uint8_t> v(m->pktlen); mbuf_copydata(m, 0, m->pktlen, v.data());
    size_t sum = 0; for (mbuf_t n = m; n; n = n->next) sum += n->len; assert(sum == m->pktlen); return v;
}}

// ---- the kernel's constants, structs and inlines, cut from its headers ----
typedef uint8_t u_int8_t;
#define IEEE80211_ADDR_LEN 6
{constants}
#define IEEE80211_ADDR_EQ(a, b) (memcmp(a, b, IEEE80211_ADDR_LEN) == 0)
#define IEEE80211_ADDR_COPY(d, s) memcpy(d, s, IEEE80211_ADDR_LEN)
#define IEEE80211_RSNIE_MAXLEN 255
struct ieee80211_pmk;
{structs}
{inlines}

// ---- the net80211 objects, as far as the cut code reads them ----
struct ieee80211_rxinfo {{ uint32_t rxi_flags; }};
struct ieee80211_node;
struct ieee80211com;
struct _ifnet {{ struct {{ int unused; }} if_snd; void (*if_start)(_ifnet *); uint64_t if_ibytes, if_imcasts;
    int if_flags; const char *if_xname; }};
struct ieee80211_node {{
    uint8_t ni_macaddr[6], ni_bssid[6], ni_nonce[32], ni_pmk[32], ni_pmkid[16];
    uint32_t ni_flags; uint32_t ni_rsnprotos, ni_supported_rsnprotos, ni_rsnakms, ni_supported_rsnakms, ni_rsnciphers;
    enum ieee80211_cipher ni_rsncipher, ni_rsngroupcipher, ni_rsngroupmgmtcipher;
    uint16_t ni_rsncaps; uint8_t ni_rsnxecaps; uint8_t *ni_rsnie; int ni_rsn_supp_state; uint64_t ni_replaycnt;
    uint8_t ni_replaycnt_ok; int ni_port_valid; int ni_assoc_fail; struct ieee80211_key ni_pairwise_key;
}};
struct ieee80211_stats_sim {{
    uint32_t is_rx_eapol_key, is_rx_eapol_replay, is_rx_eapol_badmic, is_rx_nombuf, is_tx_nombuf, is_ccmp_replays,
        is_ccmp_dec_errs, is_cmac_replays, is_cmac_icv_errs, is_rx_elem_toosmall, is_rx_unencrypted, is_rx_wepfail,
        is_rx_nowep;
}};
struct ieee80211com {{
    _ifnet ic_if; int ic_opmode; uint32_t ic_flags, ic_xflags, ic_caps; int ic_state;
    uint32_t ic_rsnprotos, ic_rsnakms, ic_rsnciphers; enum ieee80211_cipher ic_rsngroupcipher, ic_rsngroupmgmtcipher;
    uint8_t ic_myaddr[6], ic_nonce[32], ic_psk[32], ic_sae_pt[512], ic_sae_pwe[128]; int ic_sae_pt_valid, ic_sae_pwe_valid;
    int ic_wpa3; bool ic_wcl_enterprise, ic_wcl_suiteb; struct ieee80211_key ic_nw_keys[6]; int ic_igtk_kid, ic_def_txkey;
    ieee80211_node *ic_bss; ieee80211_stats_sim ic_stats; TAILQ_HEAD(, ieee80211_pmk) ic_pmksa;
    int (*ic_set_key)(ieee80211com *, ieee80211_node *, ieee80211_key *);
    void (*ic_delete_key)(ieee80211com *, ieee80211_node *, ieee80211_key *);
    void (*ic_recv_mgmt)(ieee80211com *, mbuf_t, ieee80211_node *, ieee80211_rxinfo *, int);
}};
static int simLegacyEapol = 0, simLegacyRxNote = 0;

// ---- what the station sends, and the state machine edges ----
static std::vector<std::string> simOut;
static std::string simHex(const uint8_t *p, size_t n) {{ static const char *d = "0123456789abcdef"; std::string s;
    for (size_t i = 0; i < n; ++i) {{ s += d[p[i] >> 4]; s += d[p[i] & 15]; }} return s; }}
static std::vector<mbuf_t> simQueue;
static int ifq_enqueue(void *, mbuf_t m) {{ simQueue.push_back(m); return 0; }}
static void simStart(_ifnet *) {{
    for (mbuf_t m : simQueue) {{ auto v = simFlat(m);
        assert(v.size() >= 14 && v[12] == 0x88 && v[13] == 0x8e);
        simOut.push_back("eapol " + simHex(v.data(), 6) + " " + simHex(v.data() + 14, v.size() - 14)); mbuf_freem(m); }}
    simQueue.clear();
}}
#define IEEE80211_SEND_MGMT(ic, ni, type, arg) simSendMgmt(ic, ni, type, arg)
static int simSendMgmt(ieee80211com *, ieee80211_node *, int type, int arg) {{
    simOut.push_back("mgmt " + std::to_string(type) + " " + std::to_string(arg)); return 0; }}
static void ieee80211_new_state(ieee80211com *ic, int state, int) {{
    ic->ic_state = state; simOut.push_back("state " + std::to_string(state)); }}
static void ieee80211_set_link_state(ieee80211com *, int state) {{ simOut.push_back("link " + std::to_string(state)); }}
static void simRecvMgmt(ieee80211com *, mbuf_t m, ieee80211_node *, ieee80211_rxinfo *, int subtype) {{
    auto v = simFlat(m); simOut.push_back("mgmt-rx " + std::to_string(subtype) + " " + simHex(v.data(), v.size())); }}
static int ieee80211_action_is_robust(uint8_t) {{ return 1; }}
static mbuf_t ieee80211_input_hwdecrypt(ieee80211com *, ieee80211_node *, mbuf_t, ieee80211_rxinfo *) {{ abort(); }}
static void ieee80211_disable_wep(ieee80211com *ic) {{ ic->ic_flags &= ~IEEE80211_F_WEPON; }}
static void itlWCLTrace(char, uint32_t, uint32_t, uint32_t) {{}}
static bool ieee80211_is_8021x_akm(enum ieee80211_akm akm) {{ return akm == IEEE80211_AKM_8021X || akm == IEEE80211_AKM_SHA256_8021X; }}
static int ieee80211_node_allow_wpa3(ieee80211com *, const ieee80211_node *) {{ return 0; }}
// Only the 32-byte (pre-G10) PMK paths reach these; no Suite-B scenario may.
static void ieee80211_derive_pmkid(enum ieee80211_akm, const uint8_t *, const uint8_t *, const uint8_t *, uint8_t *) {{ abort(); }}
static void ieee80211_eapol_msg1_replay(ieee80211com *, ieee80211_node *) {{ abort(); }}
// 802.11r/k/v (ieee80211_fastroam.c, on master next to G10) as it is without -itlfastroam: never picks an FT AKM.
// Its hooks must stay out of a Suite-B join: choose_rsnparams and installWCLKey return before reaching them.
static int ieee80211_fr_choose(ieee80211com *ic, ieee80211_node *) {{ assert(!ic->ic_wcl_suiteb); return 0; }}
static void ieee80211_fr_set_msk(ieee80211com *ic, const uint8_t *, size_t) {{ assert(!ic->ic_wcl_suiteb); }}
static void ieee80211_fr_join_reset(ieee80211com *) {{ }}
// The pre-G10 ciphers: no Suite-B key may land in them.
#define SIM_NO(name) static int name##_set_key(ieee80211com *, ieee80211_key *) {{ abort(); }} \
    static void name##_delete_key(ieee80211com *, ieee80211_key *) {{ abort(); }} \
    static mbuf_t name##_encrypt(ieee80211com *, mbuf_t, ieee80211_key *) {{ abort(); }} \
    static mbuf_t name##_decrypt(ieee80211com *, mbuf_t, ieee80211_key *) {{ abort(); }}
SIM_NO(ieee80211_wep) SIM_NO(ieee80211_tkip) SIM_NO(ieee80211_ccmp)
static int ieee80211_bip_set_key(ieee80211com *, ieee80211_key *) {{ abort(); }}
static void ieee80211_bip_delete_key(ieee80211com *, ieee80211_key *) {{ abort(); }}
static mbuf_t ieee80211_bip_encap(ieee80211com *, mbuf_t, ieee80211_key *) {{ abort(); }}
static mbuf_t ieee80211_bip_decap(ieee80211com *, mbuf_t, ieee80211_key *) {{ abort(); }}
#define LLC_SNAPFRAMELEN 8
#define ETHERTYPE_PAE 0x888e

#include <net80211/ieee80211_suiteb.h>
#include "WCL.hpp"

#ifndef htons
#define htons(x) OSSwapHostToBigInt16(x)
#endif
struct ieee80211_pmk *ieee80211_pmksa_find(struct ieee80211com *, struct ieee80211_node *, const u_int8_t *);
struct ieee80211_pmk *ieee80211_pmksa_add(struct ieee80211com *, enum ieee80211_akm, const u_int8_t *, const u_int8_t *, u_int32_t);
int ieee80211_must_update_group_key(struct ieee80211_key *, const uint8_t *, int);

// ---- net80211, cut from its sources ----
{net80211}

// ---- ieee80211_suiteb.c, whole (it calls the kernel's AES, SHA-384 and key unwrap, linked below) ----
#include "{suiteb_path}"

static int simMatchRsn(ieee80211com *ic, ieee80211_node *ni)
{{
    int fail = 0;
{rsn_check}
    return fail;
}}

static mbuf_t simRxData(ieee80211com *ic, ieee80211_node *ni, mbuf_t m)
{{
    ieee80211_rxinfo rxinfo = {{0}}, *rxi = &rxinfo;
    struct ieee80211_frame *wh = mtod(m, struct ieee80211_frame *);
{data_rx}
    return m;
err:
out:
    if (m) mbuf_freem(m);
    return NULL;
}}

static void simRxMgmt(ieee80211com *ic, ieee80211_node *ni, mbuf_t m)
{{
    ieee80211_rxinfo rxinfo = {{0}}, *rxi = &rxinfo;
    struct ieee80211_frame *wh = mtod(m, struct ieee80211_frame *);
    int subtype = wh->i_fc[0] & IEEE80211_FC0_SUBTYPE_MASK;
{mgmt_rx}
    (*ic->ic_recv_mgmt)(ic, m, ni, rxi, subtype);
    mbuf_freem(m);
    return;
out:
    if (m) mbuf_freem(m);
    simOut.push_back("mgmt-drop");
}}

#ifdef AIRPORT_WCL
// ---- AirportItlwm's WCL pieces, cut from WCL.cpp ----
struct Hal {{ ieee80211com *ic; ieee80211com *get80211Controller() {{ return ic; }} }};
struct AirportItlwmSkywalkInterface {{
    Hal *fHalService;
    void clearWCLPMKSA() {{ ieee80211com *ic = fHalService->ic; ieee80211_pmk *p;
        while ((p = TAILQ_FIRST(&ic->ic_pmksa))) {{ TAILQ_REMOVE(&ic->ic_pmksa, p, pmk_next); free(p); }} }}
    IOReturn installWCLKey(apple80211_key *key)
{install}
    IOReturn installWCLSuiteBKey(apple80211_key *key)
{install_suiteb}
    // startWCLJoin: the classification and the security setup, as WCL.cpp has them.
    IOReturn joinSecurity(AirportWCL::JoinRequest &join, bool *suiteBOut)
    {{
        ieee80211com *ic = fHalService->get80211Controller();
{join_head}
        if (!supported) return kIOReturnUnsupported;
        *suiteBOut = suiteB;
{join_security}
        if (enterprise) {{
{join_cache}
        }}
        }}
        (void)personal; (void)sae;
        return kIOReturnSuccess;
    }}
    // leaveWCLNetwork: the security teardown.
    void leaveSecurity()
    {{
        ieee80211com *ic = fHalService->get80211Controller();
{leave_security}
    }}
}};
static Hal hal;
static AirportItlwmSkywalkInterface wif = {{&hal}};
#else
// The Sonoma/Ventura build: no WCL, no ieee80211_suiteb.c.
static struct {{ int pmkValid, ptkValid; uint8_t pmk[48], ptk[88]; }} suiteb;
static struct {{ int valid; }} suitebStash;
static int ieee80211_suiteb_active;
#endif

// ---- the command loop: tests/suiteb_join_sim.py is the access point ----
static std::vector<uint8_t> unhex(const char *s) {{ std::vector<uint8_t> v; while (s[0] && s[1] && s[0] != ' ' && s[0] != '\n') {{
    unsigned b; sscanf(s, "%2x", &b); v.push_back((uint8_t)b); s += 2; }} return v; }}
static ieee80211com ic;
static ieee80211_node ni;
static void simClearPMKSA() {{ ieee80211_pmk *p;
    while ((p = TAILQ_FIRST(&ic.ic_pmksa))) {{ TAILQ_REMOVE(&ic.ic_pmksa, p, pmk_next); free(p); }} }}

static void resetStation() {{
    for (int i = 0; i < 6; ++i) if (ic.ic_nw_keys[i].k_cipher != IEEE80211_CIPHER_NONE) ieee80211_delete_key(&ic, &ni, &ic.ic_nw_keys[i]);
    if (ni.ni_pairwise_key.k_cipher != IEEE80211_CIPHER_NONE) ieee80211_delete_key(&ic, &ni, &ni.ni_pairwise_key);
    simClearPMKSA();
    if (ni.ni_rsnie) free(ni.ni_rsnie);
    memset(&ni, 0, sizeof(ni));
    memset(&ic.ic_stats, 0, sizeof(ic.ic_stats));
    uint8_t my[6] = {{0x02, 0x00, 0x5e, 0x11, 0x22, 0x33}};
    memcpy(ic.ic_myaddr, my, 6);
    ic.ic_opmode = IEEE80211_M_STA; ic.ic_caps = IEEE80211_C_RSN; ic.ic_state = IEEE80211_S_SCAN;
    // ieee80211_crypto_attach's defaults
    ic.ic_rsnprotos = IEEE80211_PROTO_RSN; ic.ic_rsnakms = IEEE80211_AKM_PSK; ic.ic_rsnciphers = IEEE80211_CIPHER_CCMP;
    ic.ic_rsngroupcipher = IEEE80211_CIPHER_CCMP; ic.ic_rsngroupmgmtcipher = IEEE80211_CIPHER_BIP;
    ic.ic_if.if_start = simStart; ic.ic_if.if_flags = 0; ic.ic_if.if_xname = "en1";
    ic.ic_set_key = ieee80211_set_key;      // iwx_set_key: every cipher but CCMP falls back to this
    ic.ic_delete_key = ieee80211_delete_key;
    ic.ic_recv_mgmt = simRecvMgmt; ic.ic_bss = &ni;
}}

static void dumpKey(const char *what, const ieee80211_key *k) {{
    char line[512];
    snprintf(line, sizeof(line), "key %s cipher=%u len=%u flags=%u id=%u tsc=%llu mgmt_rsc=%llu rsc0=%llu priv=%d key=", what,
             (unsigned)k->k_cipher, k->k_len, k->k_flags, k->k_id, (unsigned long long)k->k_tsc,
             (unsigned long long)k->k_mgmt_rsc, (unsigned long long)k->k_rsc[0], k->k_priv != NULL);
    simOut.push_back(std::string(line) + simHex(k->k_key, k->k_len));
}}

int main() {{
    TAILQ_INIT(&ic.ic_pmksa);
#ifdef AIRPORT_WCL
    hal.ic = &ic;
#endif
    resetStation();
    char line[8192];
    while (fgets(line, sizeof(line), stdin)) {{
        char cmd[32] = {{0}}; sscanf(line, "%31s", cmd);
        const char *arg = line + strlen(cmd); while (*arg == ' ') ++arg;
        simOut.clear();
        if (!strcmp(cmd, "reset")) {{
            resetStation();
        }} else if (!strcmp(cmd, "clock")) {{
            simNowMs += strtoull(arg, NULL, 10);
#ifdef AIRPORT_WCL
        }} else if (!strcmp(cmd, "join")) {{
            // WCL's association request, as the 0x2cc-byte buffer macOS hands over.
            auto raw = unhex(arg);
            AirportWCL::JoinRequest join;
            if (!AirportWCL::decodeJoin(raw.data(), raw.size(), join)) {{ simOut.push_back("join decode-failed"); }}
            else {{ bool suiteB = false; IOReturn r = wif.joinSecurity(join, &suiteB);
                int pmksa = 0; ieee80211_pmk *p; TAILQ_FOREACH(p, &ic.ic_pmksa, pmk_next) ++pmksa;
                char out[256]; snprintf(out, sizeof(out), "join rc=%d suiteb=%d enterprise=%d wcl_suiteb=%d active=%d akms=%u ciphers=%u group=%u mfp=%d pmksa=%d",
                    r, suiteB, ic.ic_wcl_enterprise, ic.ic_wcl_suiteb, ieee80211_suiteb_active, ic.ic_rsnakms, ic.ic_rsnciphers,
                    (unsigned)ic.ic_rsngroupcipher, (ic.ic_caps & IEEE80211_C_MFP) != 0, pmksa);
                simOut.push_back(out); }}
#endif
        }} else if (!strcmp(cmd, "beacon")) {{
            // The AP's RSN element as ieee80211_recv_probe_resp copies it, then match_bss's RSN check,
            // choose_rsnparams and the association request's RSN element.
            char bssidHex[32] = {{0}}, ieHex[1024] = {{0}}; sscanf(arg, "%31s %1023s", bssidHex, ieHex);
            auto bssid = unhex(bssidHex); auto ie = unhex(ieHex);
            memcpy(ni.ni_macaddr, bssid.data(), 6); memcpy(ni.ni_bssid, bssid.data(), 6);
            struct ieee80211_rsnparams rsn; memset(&rsn, 0, sizeof(rsn));
            ni.ni_rsnprotos = ni.ni_supported_rsnprotos = 0; ni.ni_rsnakms = ni.ni_rsnciphers = 0;
            ni.ni_rsngroupcipher = ni.ni_rsngroupmgmtcipher = (enum ieee80211_cipher)0; ni.ni_rsncaps = 0;
            int status = ieee80211_parse_rsn(&ic, ie.data(), &rsn);
            if (status == 0) {{
                ni.ni_supported_rsnprotos |= IEEE80211_PROTO_RSN;
                if (ni.ni_rsnie) free(ni.ni_rsnie);
                ni.ni_rsnie = (uint8_t *)malloc(ie.size(), 0, 0); memcpy(ni.ni_rsnie, ie.data(), ie.size());
                ni.ni_rsnprotos = IEEE80211_PROTO_RSN; ni.ni_rsnakms = rsn.rsn_akms; ni.ni_rsnciphers = rsn.rsn_ciphers;
                ni.ni_rsngroupcipher = rsn.rsn_groupcipher; ni.ni_rsngroupmgmtcipher = rsn.rsn_groupmgmtcipher;
                ni.ni_rsncaps = rsn.rsn_caps;
            }}
            int fail = simMatchRsn(&ic, &ni);
            char out[160]; snprintf(out, sizeof(out), "match parse=%d fail=%d akms=%u", status, fail, ni.ni_rsnakms);
            simOut.push_back(out);
            if (!fail) {{
                ieee80211_choose_rsnparams(&ic);
                uint8_t frm[2 + IEEE80211_RSNIE_MAXLEN]; uint8_t *end = ieee80211_add_rsn(frm, &ic, &ni);
                char o2[96]; snprintf(o2, sizeof(o2), "chosen akms=%u ciphers=%u cipher=%u mfp=%d ", ni.ni_rsnakms, ni.ni_rsnciphers,
                    (unsigned)ni.ni_rsncipher, (ni.ni_flags & IEEE80211_NODE_MFP) != 0);
                simOut.push_back(std::string(o2) + "assoc-rsn " + simHex(frm, (size_t)(end - frm)));
                // associated: the supplicant waits for Message 1
                ic.ic_state = IEEE80211_S_RUN; ni.ni_rsn_supp_state = RSNA_SUPP_PTKSTART; ni.ni_port_valid = 0;
            }}
        }} else if (!strcmp(cmd, "eap")) {{
            // An EAP packet from the AP, as ieee80211_enqueue_data sees it (Ethernet header first).
            unsigned code = 0, type = 0; sscanf(arg, "%u %u", &code, &type);
            std::vector<uint8_t> f = {{0,0,0,0,0,0, 0,0,0,0,0,0, 0x88,0x8e, 2, 0, 0, 5, (uint8_t)code, 7, 0, 5, (uint8_t)type}};
            mbuf_t m = simChain(f, 0); ieee80211_eapol_rx_note(&ic, &ni, m); mbuf_freem(m);
#ifdef AIRPORT_WCL
        }} else if (!strcmp(cmd, "key")) {{
            // WCL's setCIPHER_KEY: cipher, length, the key bytes (up to 64), optional BSSID.
            unsigned cipher = 0, len = 0; char keyHex[160] = {{0}}, eaHex[32] = {{0}};
            sscanf(arg, "%u %u %159s %31s", &cipher, &len, keyHex, eaHex);
            apple80211_key k; memset(&k, 0, sizeof(k)); k.key_cipher_type = cipher; k.key_len = len;
            auto kb = unhex(keyHex); memcpy(k.key, kb.data(), min(kb.size(), (size_t)(sizeof(k.key) + sizeof(k.pad))));
            if (eaHex[0]) {{ auto ea = unhex(eaHex); memcpy(&k.key_ea, ea.data(), 6); }}
            simOut.push_back("key-rc " + std::to_string(wif.installWCLKey(&k)));
#endif
        }} else if (!strcmp(cmd, "eapol")) {{
            // An EAPOL frame from the AP, Ethernet header first, split over mbufs at <piece>.
            unsigned piece = 0; char fHex[4096] = {{0}}; sscanf(arg, "%u %4095s", &piece, fHex);
            auto f = unhex(fHex); std::vector<uint8_t> e(ic.ic_myaddr, ic.ic_myaddr + 6);
            e.insert(e.end(), ni.ni_macaddr, ni.ni_macaddr + 6); e.push_back(0x88); e.push_back(0x8e);
            e.insert(e.end(), f.begin(), f.end());
            ieee80211_eapol_key_input(&ic, simChain(e, piece), &ni);
        }} else if (!strcmp(cmd, "rx")) {{
            unsigned piece = 0; char fHex[4096] = {{0}}; sscanf(arg, "%u %4095s", &piece, fHex);
            auto f = unhex(fHex); mbuf_t m = simChain(f, piece);
            if ((f[0] & IEEE80211_FC0_TYPE_MASK) == IEEE80211_FC0_TYPE_MGT) simRxMgmt(&ic, &ni, m);
            else {{ m = simRxData(&ic, &ni, m);
                if (m) {{ auto v = simFlat(m); simOut.push_back("data-rx " + simHex(v.data(), v.size())); mbuf_freem(m); }}
                else simOut.push_back("data-drop"); }}
        }} else if (!strcmp(cmd, "tx")) {{
            // An outgoing frame after ieee80211_encap (Protected set when TXPROT), through iwx_tx's software path.
            unsigned piece = 0; char fHex[4096] = {{0}}; sscanf(arg, "%u %4095s", &piece, fHex);
            auto f = unhex(fHex);
            if (!(ni.ni_flags & IEEE80211_NODE_TXPROT)) {{ simOut.push_back("tx-unprotected"); }}
            else {{ f[1] |= IEEE80211_FC1_PROTECTED; mbuf_t m = simChain(f, piece);
                struct ieee80211_key *k = ieee80211_get_txkey(&ic, mtod(m, struct ieee80211_frame *), &ni);
                m = ieee80211_encrypt(&ic, m, k);
                if (m) {{ auto v = simFlat(m); simOut.push_back("tx80211 " + simHex(v.data(), v.size())); mbuf_freem(m); }}
                else simOut.push_back("tx-failed"); }}
#ifdef AIRPORT_WCL
        }} else if (!strcmp(cmd, "leave")) {{
            wif.leaveSecurity();
            // net80211's node cleanup on leaving: the keys go (ieee80211_node_cleanup, iwx_delete_key).
            for (int i = 0; i < 6; ++i) if (ic.ic_nw_keys[i].k_cipher != IEEE80211_CIPHER_NONE) ieee80211_delete_key(&ic, &ni, &ic.ic_nw_keys[i]);
            if (ni.ni_pairwise_key.k_cipher != IEEE80211_CIPHER_NONE) ieee80211_delete_key(&ic, &ni, &ni.ni_pairwise_key);
            ni.ni_flags = 0; ni.ni_port_valid = 0; ni.ni_rsn_supp_state = RSNA_SUPP_INITIALIZE; ni.ni_replaycnt = 0; ni.ni_replaycnt_ok = 0;
            ic.ic_state = IEEE80211_S_SCAN;
#endif
        }} else if (!strcmp(cmd, "state")) {{
            char out[512];
            snprintf(out, sizeof(out), "state supp=%d port=%d flags=%u replay=%llu badmic=%u replays=%u gcmp_replays=%u gcmp_errs=%u bip_replays=%u bip_errs=%u "
                     "pmk=%d ptk=%d stash=%d wcl_suiteb=%d active=%d legacy=%d/%d mbufs=%ld allocs=%ld igtk_kid=%d state=%d enterprise=%d",
                     ni.ni_rsn_supp_state, ni.ni_port_valid, ni.ni_flags, (unsigned long long)ni.ni_replaycnt,
                     ic.ic_stats.is_rx_eapol_badmic, ic.ic_stats.is_rx_eapol_replay, ic.ic_stats.is_ccmp_replays,
                     ic.ic_stats.is_ccmp_dec_errs, ic.ic_stats.is_cmac_replays, ic.ic_stats.is_cmac_icv_errs,
                     suiteb.pmkValid, suiteb.ptkValid, suitebStash.valid, ic.ic_wcl_suiteb, ieee80211_suiteb_active,
                     simLegacyEapol, simLegacyRxNote, simMbufs, simAllocs, ic.ic_igtk_kid, ic.ic_state, ic.ic_wcl_enterprise);
            simOut.push_back(out);
            simOut.push_back("pmk " + simHex(suiteb.pmk, sizeof(suiteb.pmk)));
            simOut.push_back("ptk " + simHex(suiteb.ptk, sizeof(suiteb.ptk)));
            dumpKey("pairwise", &ni.ni_pairwise_key);
            for (int i = 0; i < 6; ++i) {{ char w[8]; snprintf(w, sizeof(w), "nw%d", i); dumpKey(w, &ic.ic_nw_keys[i]); }}
        }} else if (!strcmp(cmd, "wpa")) {{
            // A WPA2/WPA3-Enterprise configuration as the non-WCL path (setWPA_IE etc.) makes it.
            struct ieee80211_wpaparams wpa; memset(&wpa, 0, sizeof(wpa));
            wpa.i_enabled = 1; wpa.i_protos = IEEE80211_WPA_PROTO_WPA2;
            wpa.i_akms = IEEE80211_WPA_AKM_8021X | IEEE80211_WPA_AKM_SHA256_8021X;
            wpa.i_ciphers = IEEE80211_WPA_CIPHER_CCMP; wpa.i_groupcipher = IEEE80211_WPA_CIPHER_CCMP;
            ic.ic_caps |= IEEE80211_C_MFP;
            simOut.push_back("wpa rc=" + std::to_string(ieee80211_ioctl_setwpaparms(&ic, &wpa)));
        }} else if (!strcmp(cmd, "parse")) {{
            // ieee80211_parse_rsn alone (what any scan does with a beacon).
            auto ie = unhex(arg); struct ieee80211_rsnparams rsn; memset(&rsn, 0, sizeof(rsn));
            int status = ieee80211_parse_rsn(&ic, ie.data(), &rsn);
            char out[160]; snprintf(out, sizeof(out), "parse %d akms=%u ciphers=%u group=%u mgmt=%u", status, rsn.rsn_akms,
                                    rsn.rsn_ciphers, (unsigned)rsn.rsn_groupcipher, (unsigned)rsn.rsn_groupmgmtcipher);
            simOut.push_back(out);
        }} else {{
            simOut.push_back(std::string("unknown ") + cmd);
        }}
        for (auto &s : simOut) printf("%s\n", s.c_str());
        printf(".\n");
        fflush(stdout);
    }}
    return 0;
}}
'''


CRYPTO_SHIM = r'''
#include <cstdint>
#include <cstring>
#include <cstddef>
#include <sys/types.h>
#include <machine/endian.h>
#include <libkern/OSByteOrder.h>
#define htobe64(x) OSSwapHostToBigInt64(x)
#define htobe32(x) OSSwapHostToBigInt32(x)
#define betoh32(x) OSSwapBigToHostInt32(x)
#define betoh64(x) OSSwapBigToHostInt64(x)
#define explicit_bzero(p, n) memset((p), 0, (n))
'''


def compile_station(directory, src, wcl=True, tag="station"):
    d = Path(directory)
    inc = d / ("inc-" + tag)
    for name in ("sys/systm.h", "sys/mbuf.h", "sys/malloc.h", "sys/kernel.h", "sys/endian.h",
                 "sys/_arc4random.h", "net/if_dl.h", "net/if_media.h", "IOKit/IOLib.h", "netinet/if_ether.h",
                 "net80211/ieee80211_var.h", "net80211/ieee80211_priv.h"):
        (inc / name).parent.mkdir(parents=True, exist_ok=True)
        (inc / name).write_text("" if name != "sys/systm.h" else CRYPTO_SHIM)
    # Mutations of SuiteB.hpp / WCL.hpp go into a private copy of include/ and AirportItlwm/WCL/.
    (inc / "SuiteB.hpp").write_text(src["suiteb_hpp"])
    (inc / "WCL.hpp").write_text(src["wcl_hpp"])
    suiteb_c = inc / "ieee80211_suiteb_sim.c"
    suiteb_c.write_text(src["suiteb"] if wcl else "")
    station = build_station(src, wcl).replace(str(NET / "ieee80211_suiteb.c"), str(suiteb_c))
    cpp = d / (tag + ".cpp")
    cpp.write_text(station)
    exe = d / tag
    # -fno-sanitize-address-use-after-scope: ieee80211_add_rsn_body keeps a pointer to a compound literal
    # (IEEE80211_OUI) past its full-expression, which C++ allows the compiler to reuse; the kext has
    # always done this, and the Suite-B path never reaches that line.
    common = ["xcrun", "clang++", "-x", "c++", "-std=gnu++14", "-w", "-g", "-fsanitize=address,undefined",
              "-fno-sanitize-address-use-after-scope",
              "-fno-sanitize-recover=all", "-I" + str(inc), "-I" + str(root / "itl80211/openbsd"),
              "-I" + str(root / "include"), "-I" + str(root / "AirportItlwm/WCL")]
    if wcl:
        common.append("-DAIRPORT_WCL")
    objs = []
    for c in ("aes.c", "sha2.c", "key_wrap.c"):
        obj = d / (tag + "-" + c + ".o")
        subprocess.run(common + ["-c", str(CRYPTO / c), "-o", str(obj), "-include", str(inc / "sys/systm.h")],
                       check=True)
        objs.append(str(obj))
    subprocess.run(common + ["-include", str(inc / "sys/systm.h"), str(cpp), "-x", "none", *objs, "-o", str(exe)], check=True)
    return exe


# ---- the station process ---------------------------------------------------------------------------

class Station:
    def __init__(self, exe):
        self.p = subprocess.Popen([str(exe)], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, bufsize=1)

    def __call__(self, line):
        self.p.stdin.write(line + "\n")
        self.p.stdin.flush()
        out = []
        while True:
            reply = self.p.stdout.readline()
            if reply == "":
                raise RuntimeError("station died on: " + line[:80])
            reply = reply.rstrip("\n")
            if reply == ".":
                return out
            out.append(reply)

    def close(self):
        self.p.stdin.close()
        assert self.p.wait() == 0, "station exit %d" % self.p.returncode

    def state(self):
        lines = self("state")
        s = dict(kv.split("=") for kv in lines[0].split()[1:])
        s = {k: v if "/" in v else int(v) for k, v in s.items()}
        s["pmk_bytes"] = bytes.fromhex(lines[1].split()[1])
        s["ptk_bytes"] = bytes.fromhex(lines[2].split()[1])
        keys = {}
        for line in lines[3:]:
            parts = line.split()
            fields = dict(kv.split("=", 1) for kv in parts[2:])
            keys[parts[1]] = {k: (bytes.fromhex(v) if k == "key" else int(v)) for k, v in fields.items()}
        s["keys"] = keys
        return s


# ---- the scenarios -----------------------------------------------------------------------------------

STA = bytes.fromhex("02005e112233")
BSSID = bytes.fromhex("02aabbccdd01")
CIPHER_GCMP256, CIPHER_BIP_GMAC256 = 0x40, 0x80
AKM_SUITEB = 0x20
SWCRYPTO, KEY_GROUP, KEY_TX, KEY_IGTK = 0x80, 0x1, 0x2, 0x4
NODE_RXPROT, NODE_TXPROT, NODE_RXMGMTPROT, NODE_TXMGMTPROT, NODE_MFP = 0x8, 0x10, 0x20, 0x40, 0x80
AUTH_WPA2, AUTH_WPA3_ENTERPRISE = 1 << 2, 1 << 14
REASON_RSN_DIFFERENT_IE, REASON_BAD_PAIRWISE_CIPHER = 17, 19
SUBTYPE_DEAUTH = 0xc0
EXPECTED_ASSOC_RSN = ap.rsn_element()    # what the station must put in its association request


def join_buffer(upper=AUTH_WPA3_ENTERPRISE, rsn=None, key=b"", cipher=0, ssid=b"corp-192"):
    """WCL's association request as decodeJoin reads it (WCL.hpp offsets)."""
    rsn = ap.rsn_element() if rsn is None else rsn
    b = bytearray(0x2cc)
    struct.pack_into("<II", b, 0x10, 1, upper)
    struct.pack_into("<I", b, 0x1c, len(ssid))
    b[0x20:0x20 + len(ssid)] = ssid
    struct.pack_into("<II", b, 0x44, len(key), cipher)
    b[0x50:0x50 + len(key)] = key
    struct.pack_into("<H", b, 0xd4, len(rsn))
    b[0xd6:0xd6 + len(rsn)] = rsn
    struct.pack_into("<I", b, 0x214, 1)
    b[0x21c:0x222] = BSSID
    return bytes(b).hex()


def expect(cond, what):
    if not cond:
        raise AssertionError(what)


def first(lines, prefix):
    for line in lines:
        if line.startswith(prefix):
            return line
    return None


def eapol_out(lines):
    """The EAPOL frames the station sent: (destination, frame)."""
    out = []
    for line in lines:
        if line.startswith("eapol "):
            _, dst, frame = line.split()
            out.append((bytes.fromhex(dst), bytes.fromhex(frame)))
    return out


def associate(sta, upper=AUTH_WPA3_ENTERPRISE, join_key=b"", join_cipher=0, beacon=None):
    """WCL join + the AP's beacon. Returns the join line."""
    sta("reset")
    j = first(sta("join " + join_buffer(upper, key=join_key, cipher=join_cipher)), "join ")
    expect(j and "rc=0 suiteb=1 enterprise=1 wcl_suiteb=1 active=1" in j, "Suite-B join set up: %s" % j)
    expect("akms=%d ciphers=%d group=%d mfp=1 pmksa=0" % (AKM_SUITEB, CIPHER_GCMP256, CIPHER_GCMP256) in j, j)
    m = sta("beacon %s %s" % (BSSID.hex(), (beacon or ap.rsn_element()).hex()))
    expect(m[0].startswith("match parse=0 fail=0 akms=%d" % AKM_SUITEB), "AP matched: %s" % m)
    chosen = m[1]
    expect(chosen.startswith("chosen akms=%d ciphers=%d cipher=%d mfp=1 " % (AKM_SUITEB, CIPHER_GCMP256, CIPHER_GCMP256)), chosen)
    expect(bytes.fromhex(chosen.split("assoc-rsn ")[1]) == EXPECTED_ASSOC_RSN,
           "association RSN element is the 192-bit one: " + chosen)
    return j


def eap_success(sta):
    expect(sta("eap 1 1") == [], "EAP-Request/Identity")
    sta("eap 2 1")
    sta("eap 1 13")    # EAP-TLS
    expect(sta("eap 3 0") == [], "EAP-Success")


def four_way(sta, a, piece=0, msk=None):
    """Messages 1-4. Returns the state after Message 4."""
    out = eapol_out(sta("eapol %d %s" % (piece, a.msg1().hex())))
    expect(len(out) == 1 and out[0][0] == BSSID, "one Message 2 to the AP: %s" % out)
    why = a.check_msg2(out[0][1], STA, EXPECTED_ASSOC_RSN)
    expect(why is None, "AP accepts Message 2: %s" % why)
    lines = sta("eapol %d %s" % (piece, a.msg3().hex()))
    out = eapol_out(lines)
    expect(len(out) == 1, "one Message 4: %s" % lines)
    expect(a.check_msg4(out[0][1]) is None, "AP accepts Message 4")
    expect("link 4" in lines and not first(lines, "mgmt "), "link up, no deauth: %s" % lines)
    return sta.state()


def check_installed(s, a):
    kck, kek, tk = a.kck, a.kek, a.tk
    expect(s["ptk_bytes"] == kck + kek + tk, "station PTK = AP PTK (KCK 24, KEK 32, TK 32)")
    pw = s["keys"]["pairwise"]
    expect(pw["cipher"] == CIPHER_GCMP256 and pw["len"] == 32 and pw["key"] == tk and pw["flags"] & SWCRYPTO and pw["priv"],
           "pairwise GCMP-256 key = TK, software crypto: %s" % pw)
    g = s["keys"]["nw%d" % a.gtk_kid]
    expect(g["cipher"] == CIPHER_GCMP256 and g["key"] == a.gtk and g["flags"] == KEY_GROUP | KEY_TX | SWCRYPTO and
           g["rsc0"] == a.gtk_pn and g["priv"], "GTK unwrapped and installed: %s" % g)
    i = s["keys"]["nw%d" % a.igtk_kid]
    expect(i["cipher"] == CIPHER_BIP_GMAC256 and i["key"] == a.igtk and i["flags"] == KEY_IGTK | SWCRYPTO and
           i["mgmt_rsc"] == a.ipn and i["priv"], "IGTK unwrapped and installed: %s" % i)
    expect(s["igtk_kid"] == a.igtk_kid, "IGTK key ID")
    expect(s["port"] == 1 and s["supp"] == 3, "port open, PTKDONE")
    want = NODE_RXPROT | NODE_TXPROT | NODE_RXMGMTPROT | NODE_TXMGMTPROT | NODE_MFP
    expect(s["flags"] & want == want, "Rx/Tx and management protection on: %#x" % s["flags"])
    expect(s["legacy"] == "0/0", "the pre-G10 EAPOL handlers never ran")


def no_keys(s):
    for name, k in s["keys"].items():
        expect(k["cipher"] == 0 and not k["priv"], "no %s key: %s" % (name, k))
    expect(s["port"] == 0, "port closed")
    expect(not s["flags"] & (NODE_RXPROT | NODE_TXPROT), "no protection on")


def happy_path(sta, kind):
    pmk = bytes(range(0x40, 0x70))
    msk = pmk + bytes(range(0xa0, 0xb0))
    assoc = associate(sta)
    expect(assoc, "join")
    eap_success(sta)
    if kind == "msk":
        lines = sta("key 9 64 %s %s" % (msk.hex(), BSSID.hex()))
    else:
        lines = sta("key 6 48 %s" % pmk.hex())
    expect(lines == ["key-rc 0"], "WCL installs the %s: %s" % (kind, lines))
    s = sta.state()
    expect(s["pmk"] == 1 and s["pmk_bytes"] == pmk, "the PMK is the first 48 bytes")
    a = ap.AccessPoint(BSSID, pmk)
    s = four_way(sta, a, piece=40 if kind == "msk" else 0)
    check_installed(s, a)
    return a


def data_exchange(sta, a):
    # AP -> STA: plain, QoS (two TIDs), sizes across mbuf chains, chained input.
    for payload, tid, piece in ((b"\xaa\xaa\x03\x00\x00\x00\x08\x00" + bytes(range(20)), None, 0),
                                (bytes(range(256)) * 2, 5, 0),
                                (bytes(1500), 3, 120),
                                (b"x", 5, 0)):
        mpdu = a.data_to_sta(payload, tid)
        lines = sta("rx %d %s" % (piece, mpdu.hex()))
        expect(len(lines) == 1 and lines[0].startswith("data-rx "), "data decrypts: %s" % lines[:1])
        plain = bytes.fromhex(lines[0].split()[1])
        expect(plain[len(plain) - len(payload):] == payload and not plain[1] & 0x40, "plaintext and Protected cleared")
        # the same frame again: replay
        expect(sta("rx 0 " + mpdu.hex()) == ["data-drop"], "replayed data frame dropped")
    # a retransmission (Retry set: outside the AAD) decrypts; the same PN again does not
    mpdu = a.data_to_sta(b"retransmitted" * 9, 6, retry=True)
    expect(first(sta("rx 0 " + mpdu.hex()), "data-rx"), "data frame with Retry decrypts")
    expect(sta("rx 0 " + mpdu.hex()) == ["data-drop"], "and is not taken twice")
    # tampered: one ciphertext bit, one MIC bit, one AAD bit (address)
    mpdu = bytearray(a.data_to_sta(b"tamper" * 10, 2))
    for i in (40, len(mpdu) - 1, 5):
        bad = bytearray(mpdu)
        bad[i] ^= 1
        expect(sta("rx 0 " + bytes(bad).hex()) == ["data-drop"], "tampered byte %d dropped" % i)
    # Retry bit is outside the AAD: a retransmission with Retry decrypts... once
    expect(first(sta("rx 0 " + bytes(mpdu).hex()), "data-rx"), "the untampered frame still decrypts")
    # unprotected data is dropped while protection is on
    plain = bytes([0x08, 0x02, 0, 0]) + STA + BSSID + BSSID + b"\x00\x00" + b"hello"
    expect(sta("rx 0 " + plain.hex()) == ["data-drop"], "unencrypted data dropped")
    # group-addressed data with the GTK
    g = a.group_data(b"broadcast" * 30, a.gtk_pn + 1)
    lines = sta("rx 0 " + g.hex())
    expect(first(lines, "data-rx") and bytes.fromhex(lines[0].split()[1]).endswith(b"broadcast" * 30), "GTK data")
    expect(sta("rx 0 " + g.hex()) == ["data-drop"], "group replay dropped")
    stale = a.group_data(b"old", a.gtk_pn)    # PN at the RSC from Message 3: already seen
    expect(sta("rx 0 " + stale.hex()) == ["data-drop"], "group PN at the initial RSC dropped")
    # STA -> AP
    last = 0
    for size, piece in ((30, 0), (300, 50), (1400, 200)):
        frame = bytes([0x88, 0x01, 0, 0]) + BSSID + STA + BSSID + b"\x00\x01" + b"\x06\x00" + bytes(range(256)) * (size // 256) + bytes(size % 256)
        lines = sta("tx %d %s" % (piece, frame.hex()))
        expect(first(lines, "tx80211"), "station encrypts: %s" % lines)
        mpdu = bytes.fromhex(lines[0].split()[1])
        got = a.from_sta(mpdu)
        expect(got is not None and got[26:] == frame[26:], "AP decrypts the station's frame")
        expect(a.rx_pn > last, "PN increases")
        last = a.rx_pn
    return last


def mgmt_frames(sta, a):
    d = a.deauth_broadcast(7, retry=True)    # Retry is outside BIP's AAD
    lines = sta("rx 0 " + d.hex())
    expect(first(lines, "mgmt-rx 192"), "BIP-GMAC-256 deauth accepted: %s" % lines)
    expect(bytes.fromhex(lines[0].split()[2]) == d[:-26], "MMIE stripped")
    expect(sta("rx 0 " + d.hex()) == ["mgmt-drop"], "replayed BIP deauth dropped")
    expect(sta("rx 0 " + a.deauth_broadcast(7, ipn=a.ipn).hex()) == ["mgmt-drop"], "same IPN dropped")
    expect(sta("rx 0 " + a.deauth_broadcast(7, forge=True).hex()) == ["mgmt-drop"], "forged (wrong IGTK) dropped")
    bad = bytearray(a.deauth_broadcast(7))
    bad[24] ^= 1    # the reason code
    expect(sta("rx 0 " + bytes(bad).hex()) == ["mgmt-drop"], "tampered BIP deauth dropped")
    plain = a.deauth_broadcast(7)[:-26]
    expect(sta("rx 0 " + plain.hex()) == ["mgmt-drop"], "group deauth without MMIE dropped")
    # A BIP-CMAC-128 style MMIE (length 16) is not ours.
    cmac = plain + bytes([76, 16]) + struct.pack("<H", a.igtk_kid) + (a.ipn + 5).to_bytes(6, "little") + bytes(8)
    expect(sta("rx 0 " + cmac.hex()) == ["mgmt-drop"], "16-byte MMIE dropped")
    s = sta.state()
    expect(s["bip_replays"] >= 2 and s["bip_errs"] >= 2, "BIP counters: %s" % s)
    # unicast deauth: GCMP-256 with the pairwise key; unprotected ones are dropped
    expect(sta("rx 0 " + a.deauth_unicast(3, protect=False).hex()) == ["mgmt-drop"], "unprotected deauth dropped")
    u = a.deauth_unicast(3)
    lines = sta("rx 0 " + u.hex())
    expect(first(lines, "mgmt-rx 192") and bytes.fromhex(lines[0].split()[2])[24:] == b"\x03\x00",
           "GCMP-protected unicast deauth accepted: %s" % lines)
    expect(sta("rx 0 " + u.hex()) == ["mgmt-drop"], "replayed unicast deauth dropped")


def scenario_happy(sta):
    global a_igtk1
    a = happy_path(sta, "msk")
    a_igtk1 = a.igtk
    data_exchange(sta, a)
    # Message 3 retransmitted (lost Message 4): answered, the key is not reinstalled (KRACK).
    tsc = sta.state()["keys"]["pairwise"]["tsc"]
    out = eapol_out(sta("eapol 0 " + a.msg3().hex()))
    expect(len(out) == 1 and a.check_msg4(out[0][1]) is None, "retransmitted Message 3 answered")
    s = sta.state()
    expect(s["keys"]["pairwise"]["tsc"] == tsc and tsc > 0, "pairwise key not reinstalled (PN kept)")
    # an old replay counter is ignored
    current = a.replay
    expect(eapol_out(sta("eapol 0 " + a.msg3(replay=1).hex())) == [], "Message 3 with an old replay counter ignored")
    a.replay = current
    # group rekey: new GTK (kid 2) and IGTK (kid 5)
    gtk1 = a.gtk
    gtk2, igtk2 = bytes(range(32, 64)), bytes(range(64, 96))
    m1 = a.group_msg1(gtk2, 2, igtk2, 5, 0x100)
    lines = sta("eapol 0 " + m1.hex())
    out = eapol_out(lines)
    expect(len(out) == 1 and a.check_group_msg2(out[0][1]) is None, "group Message 2 accepted: %s" % lines)
    s = sta.state()
    expect(s["keys"]["nw2"]["key"] == gtk2 and s["keys"]["nw2"]["cipher"] == CIPHER_GCMP256, "new GTK")
    expect(s["keys"]["nw5"]["key"] == igtk2 and s["keys"]["nw5"]["mgmt_rsc"] == 0x100 and s["igtk_kid"] == 5, "new IGTK")
    expect(s["keys"]["nw1"]["key"] == gtk1, "old GTK kept for the switch-over")
    # the same group Message 1 again: replay, nothing
    expect(eapol_out(sta("eapol 0 " + m1.hex())) == [] and sta.state()["replays"] >= 1, "replayed group Message 1 ignored")
    # tampered group Message 1: nothing sent, keys unchanged
    lines = sta("eapol 0 " + a.group_msg1(bytes(32), 1, bytes(32), 4, 0x200, tamper_mic=True).hex())
    s = sta.state()
    expect(eapol_out(lines) == [] and s["keys"]["nw1"]["key"] == gtk1 and s["keys"]["nw4"]["key"] == a_igtk1,
           "tampered group Message 1 ignored")
    a.gtk, a.gtk_kid, a.igtk, a.igtk_kid, a.ipn = gtk2, 2, igtk2, 5, 0x100
    expect(s["badmic"] == 1, "MIC failure counted")
    # data under the new group key
    g = a.group_data(b"after rekey", 1)
    expect(first(sta("rx 0 " + g.hex()), "data-rx"), "GTK kid 2 data")
    mgmt_frames(sta, a)
    s = sta.state()
    expect(s["legacy"] == "0/0", "pre-G10 handlers never ran")
    return "happy path (64-byte MSK, chained frames): PTK, 24-byte MICs, GTK/IGTK, data both ways, rekey, deauths"


def scenario_pmk48(sta):
    a = happy_path(sta, "pmk")
    data_exchange(sta, a)
    mgmt_frames(sta, a)
    return "happy path (48-byte PMK, cipher 6)"


def scenario_early_msg1(sta):
    pmk = bytes(range(0x10, 0x40))
    associate(sta)
    eap_success(sta)
    a = ap.AccessPoint(BSSID, pmk)
    sta("clock 5")
    lines = sta("eapol 0 " + a.msg1().hex())
    expect(eapol_out(lines) == [] and sta.state()["stash"] == 1, "Message 1 before the PMK is kept, not answered")
    sta("clock 300")
    lines = sta("key 9 64 %s" % (pmk + bytes(16)).hex())
    out = eapol_out(lines)
    expect(lines[-1] == "key-rc 0" and len(out) == 1, "the PMK answers the kept Message 1 at once: %s" % lines)
    expect(a.check_msg2(out[0][1], STA, EXPECTED_ASSOC_RSN) is None, "AP accepts the late Message 2")
    expect(sta.state()["stash"] == 0, "stash used once")
    lines = sta("eapol 0 " + a.msg3().hex())
    out = eapol_out(lines)
    expect(len(out) == 1 and a.check_msg4(out[0][1]) is None and "link 4" in lines, "handshake completes")
    check_installed(sta.state(), a)
    # A PMK more than 2 s late: no answer; the AP's retransmission is answered instead.
    associate(sta)
    eap_success(sta)
    a = ap.AccessPoint(BSSID, pmk)
    sta("eapol 0 " + a.msg1().hex())
    sta("clock 2500")
    lines = sta("key 6 48 " + pmk.hex())
    expect(lines == ["key-rc 0"], "a stale Message 1 is not answered: %s" % lines)
    out = eapol_out(sta("eapol 0 " + a.msg1().hex()))
    expect(len(out) == 1 and a.check_msg2(out[0][1], STA, EXPECTED_ASSOC_RSN) is None, "retransmission answered")
    # EAP restarted after Message 1: the kept Message 1 goes, the PMK is not taken as the AP's.
    associate(sta)
    eap_success(sta)
    a = ap.AccessPoint(BSSID, pmk)
    sta("eapol 0 " + a.msg1().hex())
    sta("eap 1 1")
    expect(sta.state()["stash"] == 0, "Request/Identity drops the kept Message 1")
    expect(sta("key 6 48 " + pmk.hex()) == ["key-rc 0"], "no Message 2 from a dropped Message 1")
    return "Message 1 before the PMK (G5): kept, answered once when the PMK comes; stale/restarted not answered"


def scenario_wrong_pmk(sta):
    associate(sta)
    eap_success(sta)
    expect(sta("key 6 48 " + bytes(48).hex()) == ["key-rc 0"], "a PMK")
    a = ap.AccessPoint(BSSID, bytes([1]) * 48)
    out = eapol_out(sta("eapol 0 " + a.msg1().hex()))
    expect(len(out) == 1, "Message 2 sent")
    expect(a.check_msg2(out[0][1], STA, EXPECTED_ASSOC_RSN) == "MIC", "AP rejects Message 2 (wrong PMK)")
    # Even if the AP went on (its PTK from its PMK and our SNonce), Message 3 fails our MIC check.
    a.kck, a.kek, a.tk = ap.ptk(a.pmk, BSSID, STA, a.anonce, ap.parse_eapol_key(out[0][1])["nonce"])
    lines = sta("eapol 0 " + a.msg3().hex())
    s = sta.state()
    expect(eapol_out(lines) == [] and "link 4" not in lines, "no Message 4: %s" % lines)
    expect(s["badmic"] == 1 and s["ptk"] == 0, "MIC failure counted, no PTK")
    no_keys(s)
    return "wrong PMK: AP rejects Message 2; Message 3 fails the MIC; no keys"


def scenario_tampered_mic(sta):
    pmk = bytes(range(48))
    associate(sta)
    eap_success(sta)
    sta("key 6 48 " + pmk.hex())
    a = ap.AccessPoint(BSSID, pmk)
    out = eapol_out(sta("eapol 0 " + a.msg1().hex()))
    expect(a.check_msg2(out[0][1], STA, EXPECTED_ASSOC_RSN) is None, "Message 2")
    lines = sta("eapol 0 " + a.msg3(tamper_mic=True).hex())
    s = sta.state()
    expect(eapol_out(lines) == [] and s["badmic"] == 1, "tampered Message 3 refused")
    no_keys(s)
    # Key Data changed under a valid-length frame: MIC fails too
    m3 = bytearray(a.msg3())
    m3[120] ^= 0x10
    expect(eapol_out(sta("eapol 0 " + bytes(m3).hex())) == [] and sta.state()["badmic"] == 2, "tampered Key Data refused")
    no_keys(sta.state())
    # a 16-byte-MIC frame (pre-Suite-B layout) is not a Suite-B frame
    short = ap.eapol_key(ap.INFO_PAIRWISE | ap.INFO_ACK, 50, a.anonce)[:-26] + bytes(2)
    short = short[:2] + struct.pack(">H", len(short) - 4) + short[4:]
    expect(eapol_out(sta("eapol 0 " + short.hex())) == [], "99-byte header frame ignored")
    # the genuine Message 3 still completes
    lines = sta("eapol 0 " + a.msg3().hex())
    out = eapol_out(lines)
    expect(len(out) == 1 and a.check_msg4(out[0][1]) is None, "genuine Message 3 accepted after the forgeries")
    check_installed(sta.state(), a)
    return "tampered MIC / Key Data in Message 3 refused, no keys; the genuine one then completes"


def scenario_downgrade(sta):
    pmk = bytes(range(100, 148))
    results = []
    for name, rsne, extra, reason in [
            ("AKM 1 + CCMP", ap.rsn_element(group=ap.CCMP, pairwise=(ap.CCMP,), akms=(ap.AKM_8021X,), group_mgmt=ap.BIP_CMAC), b"", REASON_RSN_DIFFERENT_IE),
            ("MFPR cleared", ap.rsn_element(caps=ap.MFPC), b"", REASON_RSN_DIFFERENT_IE),
            ("AKM 12 + 1", ap.rsn_element(akms=(ap.AKM_SUITEB_192, ap.AKM_8021X)), b"", REASON_RSN_DIFFERENT_IE),
            ("second RSNE with CCMP", None, ap.rsn_element(pairwise=(ap.CCMP,)), REASON_BAD_PAIRWISE_CIPHER)]:
        associate(sta)
        eap_success(sta)
        sta("key 6 48 " + pmk.hex())
        a = ap.AccessPoint(BSSID, pmk)
        out = eapol_out(sta("eapol 0 " + a.msg1().hex()))
        expect(a.check_msg2(out[0][1], STA, EXPECTED_ASSOC_RSN) is None, "Message 2")
        lines = sta("eapol 0 " + a.msg3(rsne=rsne, extra=extra).hex())
        expect(eapol_out(lines) == [], "%s: no Message 4: %s" % (name, lines))
        expect("mgmt %d %d" % (SUBTYPE_DEAUTH, reason) in lines and "state 1" in lines,
               "%s: deauthenticated with reason %d: %s" % (name, reason, lines))
        no_keys(sta.state())
        results.append(name)
    return "downgraded RSN element in Message 3 (%s): deauth, no keys" % ", ".join(results)


def scenario_no_suiteb(sta, sta_plain):
    rsne = ap.rsn_element()
    # 1. Sonoma/Ventura (no WCL, no ieee80211_suiteb.c): the AP's element does not parse, so it never matches.
    wpa = sta_plain("wpa")
    expect(wpa in (["wpa rc=0"], ["wpa rc=52"]), "enterprise configured: %s" % wpa)
    out = sta_plain("parse " + rsne.hex())
    expect(out == ["parse %d akms=0 ciphers=0 group=0 mgmt=0" % 41] or out[0].startswith("parse 41"),
           "AKM-12 element: bad group cipher without Suite-B: %s" % out)
    m = sta_plain("beacon %s %s" % (BSSID.hex(), rsne.hex()))
    expect(m[0].startswith("match parse=41 fail=") and int(m[0].split("fail=")[1].split()[0]) != 0 and len(m) == 1,
           "card without Suite-B refuses the AP: %s" % m)
    out = sta_plain("eapol 0 " + ap.AccessPoint(BSSID, bytes(48)).msg1().hex())
    expect(eapol_out(out) == [], "nothing sent")
    s = sta_plain.state()
    no_keys(s)
    # 2. WCL, but macOS's join carries no AKM 12 (an ordinary WPA2/WPA3-Enterprise join): not Suite-B,
    #    AKM 12 stays unknown, the AP does not match, and a 48-byte PMK is refused.
    sta("reset")
    j = first(sta("join " + join_buffer(AUTH_WPA2 | AUTH_WPA3_ENTERPRISE,
                                        rsn=ap.rsn_element(group=ap.CCMP, pairwise=(ap.CCMP,), akms=(ap.AKM_8021X, ap.AKM_SHA256_8021X),
                                                           caps=ap.MFPC, group_mgmt=None))), "join")
    expect("suiteb=0 enterprise=1 wcl_suiteb=0 active=0" in j, j)
    m = sta("beacon %s %s" % (BSSID.hex(), rsne.hex()))
    expect(m[0].startswith("match parse=41") and len(m) == 1, "no match: %s" % m)
    expect(sta("key 6 48 " + bytes(48).hex()) == ["key-rc %d" % 0x2c2], "48-byte PMK refused off Suite-B")
    no_keys(sta.state())
    # 3. A 48-byte PMK on a join whose element has no AKM 12: the join itself is refused.
    j = first(sta("join " + join_buffer(AUTH_WPA3_ENTERPRISE, rsn=ap.rsn_element(akms=(ap.AKM_SHA256_8021X,)),
                                        key=bytes(48), cipher=6)), "join")
    expect(j.startswith("join rc=%d" % 0x2c7), "unsupported: %s" % j)
    return "card without Suite-B (non-WCL build; WCL join without AKM 12): AP refused cleanly, nothing sent, no keys"


def scenario_join_pmk(sta):
    # macOS hands a cached 48-byte PMK with the join: accepted as Suite-B, not put in the 32-byte PMKSA cache.
    sta("reset")
    j = first(sta("join " + join_buffer(key=bytes(48), cipher=6)), "join")
    expect("rc=0 suiteb=1" in j and "pmksa=0" in j, "48-byte join PMK not cached: %s" % j)
    # Both upper-auth spellings macOS might use for a 192-bit network.
    for upper in (AUTH_WPA2, AUTH_WPA3_ENTERPRISE, AUTH_WPA2 | AUTH_WPA3_ENTERPRISE):
        sta("reset")
        j = first(sta("join " + join_buffer(upper)), "join")
        expect("rc=0 suiteb=1" in j, "upper auth %#x: %s" % (upper, j))
    return "WCL join decode: AKM 12 makes the join Suite-B for every enterprise auth bit; 48-byte join PMK not cached"


def scenario_leave_rejoin(sta):
    a = happy_path(sta, "msk")
    data_exchange(sta, a)
    sta("leave")
    s = sta.state()
    expect(s["wcl_suiteb"] == 0 and s["active"] == 0 and s["enterprise"] == 0, "Suite-B off after leave")
    expect(s["pmk"] == 0 and s["ptk"] == 0 and s["stash"] == 0, "PMK, PTK and stash cleared")
    expect(s["pmk_bytes"] == bytes(48) and s["ptk_bytes"] == bytes(88), "key material zeroed")
    no_keys(s)
    expect(s["allocs"] == 1 or s["allocs"] == 0, "key contexts freed (only the RSN element copy left): %d" % s["allocs"])
    expect(sta("parse " + ap.rsn_element().hex())[0].startswith("parse 41"), "AKM 12 unknown again after leave")
    expect(sta("key 6 48 " + bytes(48).hex()) == ["key-rc %d" % 0x2c2], "48-byte PMK refused after leave")
    # rejoin: a new EAP run, a new PMK, Message 1 before it; the old PMK must not answer.
    new_pmk = bytes(range(200, 248))
    associate(sta)
    eap_success(sta)
    b = ap.AccessPoint(BSSID, new_pmk, anonce=bytes(range(32)))
    expect(eapol_out(sta("eapol 0 " + b.msg1().hex())) == [], "rejoin: Message 1 waits for the new PMK")
    out = eapol_out(sta("key 9 48 " + new_pmk.hex()))
    expect(len(out) == 1 and b.check_msg2(out[0][1], STA, EXPECTED_ASSOC_RSN) is None, "answered with the new PMK")
    lines = sta("eapol 0 " + b.msg3().hex())
    out = eapol_out(lines)
    expect(len(out) == 1 and b.check_msg4(out[0][1]) is None, "rejoin completes")
    s = sta.state()
    check_installed(s, b)
    data_exchange(sta, b)
    sta("leave")
    s = sta.state()
    expect(s["mbufs"] == 0, "no mbuf leaked: %d" % s["mbufs"])
    return "leave clears Suite-B (flags, PMK, PTK, stash, keys); rejoin with a new PMK completes"


def run(exe, exe_plain, quiet=False):
    stations = [Station(exe), Station(exe_plain)]
    sta, sta_plain = stations
    results = []
    try:
        for scenario in (scenario_join_pmk, scenario_happy, scenario_pmk48, scenario_early_msg1, scenario_wrong_pmk,
                         scenario_tampered_mic, scenario_downgrade, scenario_leave_rejoin):
            results.append(scenario(sta))
        results.append(scenario_no_suiteb(sta, sta_plain))
        s = sta.state()
        expect(s["legacy"] == "0/0", "pre-G10 EAPOL code never ran in a Suite-B join")
    finally:
        for st in stations:
            try:
                st.close()
            except Exception:
                pass
    if not quiet:
        for r in results:
            print("  - " + r)
    return results


def main():
    ap.self_check()
    mutants = "--mutants" in sys.argv
    with tempfile.TemporaryDirectory(prefix="suiteb-join-sim-") as d:
        src = load_sources()
        exe = compile_station(d, src, wcl=True, tag="wcl")
        plain = compile_station(d, src, wcl=False, tag="plain")
        results = run(exe, plain, quiet=True)
        if mutants:
            for name in MUTANTS:
                msrc = load_sources(name)
                mexe = compile_station(d, msrc, wcl=True, tag="m-" + name)
                try:
                    run(mexe, plain, quiet=True)
                except (AssertionError, RuntimeError) as e:
                    print("  mutant %-12s caught: %s" % (name, str(e).splitlines()[0][:110]))
                    continue
                raise SystemExit("mutant %s survived the simulation" % name)
    print("suiteb_join_sim: %d scenarios against an independent AP (pure-Python AES/GCM/KDF): %s" %
          (len(results), "; ".join(r.split(":")[0] for r in results)))


if __name__ == "__main__":
    main()
