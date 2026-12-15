#!/usr/bin/env python3
"""End-to-end host simulation of WPA2-Enterprise v2 joins, and of a WPA2-Personal join through the
same code (docs/WPA2-ENTERPRISE-PLAN.md G1, G3, G5, G6).

The code under test is cut from the sources, not rewritten:
- ieee80211_recv_4way_msg1 and the v2 hooks (ieee80211_eapol_msg1_stash/_replay, ieee80211_eapol_rx_note)
  from ieee80211_pae_input.c;
- ieee80211_pmksa_add and ieee80211_pmksa_find from ieee80211_crypto.c;
- AirportItlwmSkywalkInterface::installWCLKey from WCL/WCL.cpp, with validCipherKey from WCL.hpp;
- the PMK caching of startWCLJoin's enterprise branch.
Only the edges are stubs: the clock, mbufs, PTK derivation and sending Message 2 (counted, with the
PMK it would have used).
"""
from pathlib import Path
import re
import subprocess
import tempfile
from g10_strip import strip   # the code as it was before G10 (192-bit mode); suiteb_differential.py checks it

root = Path(__file__).resolve().parents[1]
pae = strip("itl80211/openbsd/net80211/ieee80211_pae_input.c", (root / "itl80211/openbsd/net80211/ieee80211_pae_input.c").read_text())
crypto = strip("itl80211/openbsd/net80211/ieee80211_crypto.c", (root / "itl80211/openbsd/net80211/ieee80211_crypto.c").read_text())
wcl = strip("AirportItlwm/WCL/WCL.cpp", (root / "AirportItlwm/WCL/WCL.cpp").read_text())


def body(source, signature):
    opening = source.index("{", source.index(signature))
    depth, end = 1, opening + 1
    while depth:
        depth += (source[end] == "{") - (source[end] == "}")
        end += 1
    return source[opening:end]


recv_msg1 = body(pae, "\nieee80211_recv_4way_msg1(struct ieee80211com *ic,")
recv_msg1 = recv_msg1.replace("(void)ieee80211_send_4way_msg2(ic, ni, key->replaycnt, &tptk);",
                              "sentMsg2(ni, key);")
assert "sentMsg2" in recv_msg1
hooks = pae[pae.index("#ifndef USE_APPLE_SUPPLICANT\n/*\n * WPA2-Enterprise"):]
hooks = hooks.replace("#include <EAPOLMsg1Stash.hpp>", "")
pmksa_add = body(crypto, "\nieee80211_pmksa_add(struct ieee80211com *ic,")
pmksa_find = body(crypto, "\nieee80211_pmksa_find(struct ieee80211com *ic,")
install = body(wcl, "IOReturn AirportItlwmSkywalkInterface::installWCLKey(apple80211_key *key)")
install = re.sub(r"static_assert\(sizeof\(apple80211_key\).*?\n", "", install)
join_cache = wcl[wcl.index("        } else if (join.keyLength == IEEE80211_PMK_LEN) {"):]
join_cache = join_cache[:join_cache.index("    } else if (auth == AirportWCL::LegacyAuth::Wep)")]
join_cache = join_cache.replace("} else if (join.keyLength == IEEE80211_PMK_LEN) {", "if (join.keyLength == IEEE80211_PMK_LEN) {", 1)

program = r'''
#include <cassert>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <sys/queue.h>
#include <initializer_list>
#include <EAPOLMsg1Stash.hpp>
#include <WCL.hpp>
#define IEEE80211_STA_ONLY 1
enum ieee80211_akm { IEEE80211_AKM_NONE = 0, IEEE80211_AKM_8021X = 1, IEEE80211_AKM_PSK = 2,
    IEEE80211_AKM_SHA256_8021X = 4, IEEE80211_AKM_SHA256_PSK = 8, IEEE80211_AKM_SAE = 16 };
static int ieee80211_is_8021x_akm(enum ieee80211_akm akm) {
    return akm == IEEE80211_AKM_8021X || akm == IEEE80211_AKM_SHA256_8021X;
}
typedef uint8_t u_int8_t; typedef uint32_t u_int32_t;
constexpr int IEEE80211_M_STA = 1, IEEE80211_M_IBSS = 2, IEEE80211_PMK_LEN = 32, IEEE80211_PMKID_LEN = 16;
constexpr int EAPOL_KEY_NONCE_LEN = 32;
constexpr uint8_t IEEE80211_ELEMID_VENDOR = 221, IEEE80211_KDE_PMKID = 4, IEEE80211_OUI[3] = {0, 0x0f, 0xac};
constexpr uint32_t IEEE80211_NODE_PMK = 1u << 4, IEEE80211_NODE_RSN_NEW_PTK = 1u << 9;
constexpr int RSNA_SUPP_INITIALIZE = 0, RSNA_SUPP_PTKSTART = 1, SAE_STATE_ACCEPTED = 8, IFF_DEBUG = 0x4;
constexpr int IEEE80211_S_RUN = 4, IEEE80211_S_SCAN = 1;
enum { kIOReturnSuccess = 0, kIOReturnBadArgument = 1, kIOReturnNotReady = 2, kIOReturnNoMemory = 3,
       kIOReturnUnsupported = 4 };
typedef int IOReturn;
enum { APPLE80211_CIPHER_PMK = 6, APPLE80211_CIPHER_PMKSA = 7, APPLE80211_CIPHER_MSK = 9 };
#define BE_READ_8(p) ((uint64_t)(p)[0] << 56 | (uint64_t)(p)[1] << 48 | (uint64_t)(p)[2] << 40 | \
    (uint64_t)(p)[3] << 32 | (uint64_t)(p)[4] << 24 | (uint64_t)(p)[5] << 16 | (uint64_t)(p)[6] << 8 | (p)[7])
#define BE_READ_2(p) ((uint16_t)((p)[0] << 8 | (p)[1]))
#define IEEE80211_ADDR_EQ(a, b) (memcmp(a, b, 6) == 0)
#define IEEE80211_ADDR_COPY(d, s) memcpy(d, s, 6)
#define DPRINTF(x)
#define XYLog(...) ((void)0)
#define ether_sprintf(x) ""
#define explicit_bzero(p, n) memset(p, 0, n)
#define malloc(size, type, flags) calloc(1, size)
static int nonceFill = 0;
#define arc4random_buf(b, n) memset(b, ++nonceFill, n)
// ---- the clock ----
static uint64_t nowMs = 10000;
static void clock_get_uptime(uint64_t *t) { *t = nowMs * 1000000; }
static void absolutetime_to_nanoseconds(uint64_t t, uint64_t *ns) { *ns = t; }
// ---- mbufs: one contiguous Ethernet frame ----
struct mbuf { size_t len; uint8_t data[512]; };
typedef mbuf *mbuf_t;
struct ether_header { uint8_t dst[6], src[6], type[2]; };
static size_t mbuf_pkthdr_len(mbuf_t m) { return m->len; }
static int mbuf_copydata(mbuf_t m, size_t off, size_t len, void *out) {
    if (off + len > m->len) return 22;
    memcpy(out, m->data + off, len);
    return 0;
}
// ---- net80211 structures, as far as the cut code reads them ----
struct ieee80211_eapol_key { uint8_t version, type, len[2], desc, info[2], keylen[2],
    replaycnt[8], nonce[32], iv[16], rsc[8], reserved[8], mic[16], paylen[2]; } __attribute__((packed));
static_assert(sizeof(ieee80211_eapol_key) == 99, "the fixed EAPOL-Key header");
struct ieee80211_ptk { uint8_t kck[16], kek[16], tk[32]; };
struct ieee80211_pmk { TAILQ_ENTRY(ieee80211_pmk) pmk_next; enum ieee80211_akm pmk_akm; uint32_t pmk_lifetime;
    uint8_t pmk_macaddr[6], pmk_key[32], pmk_pmkid[16]; };
struct ieee80211_node { int ni_rsn_supp_state = RSNA_SUPP_PTKSTART; uint8_t ni_macaddr[6], ni_bssid[6],
    ni_pmk[32], ni_nonce[32]; unsigned ni_flags = 0; uint32_t ni_rsnakms = 0; uint64_t ni_replaycnt = 0;
    uint8_t ni_replaycnt_ok = 0; struct { int sae_state; uint8_t sae_pmk[32]; } ni_sae = {}; };
struct ieee80211com { int ic_opmode = IEEE80211_M_STA; uint8_t ic_nonce[32], ic_psk[32], ic_myaddr[6];
    struct { int if_flags; const char *if_xname; } ic_if = {0, "en1"};
    struct { uint32_t is_rx_eapol_replay; } ic_stats = {};
    TAILQ_HEAD(, ieee80211_pmk) ic_pmksa; ieee80211_node *ic_bss = nullptr; int ic_state = IEEE80211_S_SCAN;
    bool ic_wcl_enterprise = false; };
static bool ieee80211_node_allow_wpa3(ieee80211com *, ieee80211_node *ni) { return ni->ni_rsnakms == IEEE80211_AKM_SAE; }
static void ieee80211_derive_pmkid(enum ieee80211_akm akm, const uint8_t *key, const uint8_t *, const uint8_t *,
                                   uint8_t *pmkid) { for (int i = 0; i < 16; ++i) pmkid[i] = uint8_t(key[i] ^ akm); }
static void ieee80211_derive_ptk(enum ieee80211_akm, const uint8_t *, const uint8_t *, const uint8_t *,
                                 const uint8_t *, const uint8_t *, ieee80211_ptk *) {}
// Message 2 is the outcome: count it and remember which PMK and replay counter it answered with.
static int msg2Sent = 0;
static uint8_t msg2Pmk[32];
static uint64_t msg2Replay = 0;
static void sentMsg2(ieee80211_node *ni, const ieee80211_eapol_key *key) {
    ++msg2Sent; memcpy(msg2Pmk, ni->ni_pmk, 32); msg2Replay = BE_READ_8(key->replaycnt);
}
struct ieee80211_pmk *ieee80211_pmksa_add(struct ieee80211com *ic, enum ieee80211_akm akm,
    const u_int8_t *macaddr, const u_int8_t *key, u_int32_t lifetime)
''' + pmksa_add + r'''
struct ieee80211_pmk *ieee80211_pmksa_find(struct ieee80211com *ic, struct ieee80211_node *ni,
    const u_int8_t *pmkid)
''' + pmksa_find + r'''
// The declarations ieee80211_proto.h gives the call sites.
void ieee80211_eapol_msg1_stash(struct ieee80211com *, const struct ieee80211_eapol_key *, struct ieee80211_node *);
void ieee80211_eapol_msg1_replay(struct ieee80211com *, struct ieee80211_node *);
void ieee80211_eapol_rx_note(struct ieee80211com *, struct ieee80211_node *, mbuf_t);
// 802.11r hooks (ieee80211_fastroam.h) as they behave without -itlfastroam/-itlft: no FT AKM is ever
// chosen, so each is the call the line had before. The MSK is only remembered for FT.
static struct ieee80211_pmk *ieee80211_fr_pmksa_find(ieee80211com *ic, ieee80211_node *ni, const uint8_t *pmkid)
{ return ieee80211_pmksa_find(ic, ni, pmkid); }
static void ieee80211_fr_derive_ptk(ieee80211com *, ieee80211_node *, int akm, const uint8_t *pmk,
    const uint8_t *aa, const uint8_t *spa, const uint8_t *anonce, const uint8_t *snonce, ieee80211_ptk *ptk)
{ ieee80211_derive_ptk((enum ieee80211_akm)akm, pmk, aa, spa, anonce, snonce, ptk); }
static void ieee80211_fr_set_msk(ieee80211com *, const uint8_t *, size_t) {}
void ieee80211_recv_4way_msg1(struct ieee80211com *ic, struct ieee80211_eapol_key *key, struct ieee80211_node *ni)
''' + recv_msg1 + "\n" + hooks + r'''
// ---- the WCL glue ----
static int traceCount = 0;
static void itlWCLTrace(char, uint32_t, uint32_t, uint32_t) { ++traceCount; }
struct apple80211_key { uint32_t version, key_len, key_cipher_type; uint16_t key_flags, key_index;
    uint8_t key[32]; uint32_t key_rsc_len; uint8_t key_rsc[8]; struct { uint8_t octet[6]; } key_ea; };
struct Hal { ieee80211com *ic; ieee80211com *get80211Controller() { return ic; } };
struct AirportItlwmSkywalkInterface {
    Hal *fHalService;
    IOReturn installWCLKey(apple80211_key *key)
''' + install + r'''
};
// startWCLJoin's enterprise branch caching a PMK that rode along with the join.
static IOReturn joinCachesPmk(ieee80211com *ic, AirportWCL::JoinRequest &join) {
    auto clearWCLPMKSA = [&]() { ieee80211_pmk *p; while ((p = TAILQ_FIRST(&ic->ic_pmksa))) { TAILQ_REMOVE(&ic->ic_pmksa, p, pmk_next); free(p); } };
''' + join_cache + r'''
    return kIOReturnSuccess;
}

// ---- frames ----
static const uint8_t kAp[6] = {0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x01};
static const uint8_t kOtherAp[6] = {0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x02};
static uint8_t keyBuf[sizeof(ieee80211_eapol_key) + 22];
static ieee80211_eapol_key *msg1(uint8_t replay, bool withPmkid, const uint8_t *pmkid = nullptr) {
    memset(keyBuf, 0, sizeof(keyBuf));
    auto k = (ieee80211_eapol_key *)keyBuf;
    k->version = 2; k->type = 3; k->desc = 2; k->info[0] = 0x00; k->info[1] = 0x8a;
    k->replaycnt[7] = replay;
    for (int i = 0; i < 32; ++i) k->nonce[i] = uint8_t(0xa0 + i);
    uint16_t pay = withPmkid ? 22 : 0;
    k->paylen[1] = uint8_t(pay);
    uint16_t body = uint16_t(95 + pay);
    k->len[0] = uint8_t(body >> 8); k->len[1] = uint8_t(body);
    if (withPmkid) {
        uint8_t *kde = keyBuf + sizeof(ieee80211_eapol_key);
        kde[0] = IEEE80211_ELEMID_VENDOR; kde[1] = 20; memcpy(kde + 2, IEEE80211_OUI, 3); kde[5] = IEEE80211_KDE_PMKID;
        memcpy(kde + 6, pmkid, 16);
    }
    return k;
}
// An EAP-Packet frame as ieee80211_enqueue_data sees it: Ethernet header, EAPOL, EAP.
static mbuf eap(uint8_t code, uint8_t type) {
    mbuf m = {};
    uint8_t f[] = {0,0,0,0,0,0, 0,0,0,0,0,0, 0x88,0x8e, 2, 0, 0, 5, code, 7, 0, 5, type};
    memcpy(m.data, f, sizeof(f)); m.len = sizeof(f);
    return m;
}
static apple80211_key wclKey(uint32_t cipher, uint32_t len, uint8_t fill) {
    apple80211_key k = {}; k.key_cipher_type = cipher; k.key_len = len; memset(k.key, fill, 32); return k;
}
static void freshNode(ieee80211com &ic, ieee80211_node &ni, uint32_t akm) {
    ieee80211_pmk *p;
    while ((p = TAILQ_FIRST(&ic.ic_pmksa))) { TAILQ_REMOVE(&ic.ic_pmksa, p, pmk_next); free(p); }
    ni = ieee80211_node(); ni.ni_rsnakms = akm; memcpy(ni.ni_macaddr, kAp, 6); memcpy(ni.ni_bssid, kAp, 6);
    ic.ic_bss = &ni; ic.ic_state = IEEE80211_S_RUN; msg2Sent = 0; memset(msg2Pmk, 0, 32);
    ieee80211_msg1_stash.clear();
}
static int countPmk(ieee80211com &ic) { int n = 0; ieee80211_pmk *p; TAILQ_FOREACH(p, &ic.ic_pmksa, pmk_next) ++n; return n; }

int main() {
    ieee80211com ic; TAILQ_INIT(&ic.ic_pmksa); memset(ic.ic_psk, 0x5a, 32);
    ieee80211_node ni;
    Hal hal{&ic};
    AirportItlwmSkywalkInterface wif{&hal};
    uint8_t pmk32[32];

    // 1. WPA2-Personal (PSK): Message 1 is answered at once with the PSK, nothing is stashed, EAP
    //    frames change nothing, and a key install is refused as before (not an enterprise join).
    freshNode(ic, ni, IEEE80211_AKM_PSK); ic.ic_wcl_enterprise = false;
    { mbuf m = eap(1, 1); ieee80211_eapol_rx_note(&ic, &ni, &m); m = eap(3, 0); ieee80211_eapol_rx_note(&ic, &ni, &m); }
    ieee80211_recv_4way_msg1(&ic, msg1(1, false), &ni);
    memset(pmk32, 0x5a, 32);
    assert(msg2Sent == 1 && memcmp(msg2Pmk, pmk32, 32) == 0 && "PSK join answers Message 1 with the PSK");
    assert(!ieee80211_msg1_stash.valid && "personal never stashes");
    { auto k = wclKey(APPLE80211_CIPHER_PMK, 32, 1); assert(wif.installWCLKey(&k) == kIOReturnNotReady); }
    // WPA2-Personal with SHA256-PSK: the same.
    freshNode(ic, ni, IEEE80211_AKM_SHA256_PSK);
    ieee80211_recv_4way_msg1(&ic, msg1(1, false), &ni);
    assert(msg2Sent == 1 && memcmp(msg2Pmk, pmk32, 32) == 0 && !ieee80211_msg1_stash.valid);

    // 2. Enterprise, SHA256-802.1X negotiated, full EAP, 64-byte MSK from WCL, Message 1 before the PMK.
    freshNode(ic, ni, IEEE80211_AKM_SHA256_8021X); ic.ic_wcl_enterprise = true;
    // The join carried a PMK cached from an earlier session: stored under both 802.1X AKMs (G3).
    AirportWCL::JoinRequest join = {}; join.keyLength = 32; memset(join.key, 0x11, 32); memcpy(join.bssid, kAp, 6);
    assert(joinCachesPmk(&ic, join) == kIOReturnSuccess && countPmk(ic) == 2);
    assert(ieee80211_pmksa_find(&ic, &ni, nullptr) && "found for SHA256-802.1X (the old code missed this)");
    // The AP has forgotten it and starts full EAP: Request/Identity drops it (G6).
    { mbuf m = eap(1, 1); ieee80211_eapol_rx_note(&ic, &ni, &m); }
    assert(countPmk(ic) == 0 && "stale PMK dropped on EAP-Request/Identity");
    { mbuf m = eap(2, 1); ieee80211_eapol_rx_note(&ic, &ni, &m); }   // our Response: nothing
    { mbuf m = eap(1, 25); ieee80211_eapol_rx_note(&ic, &ni, &m); }  // PEAP Request: nothing
    { mbuf m = eap(3, 0); ieee80211_eapol_rx_note(&ic, &ni, &m); }   // EAP-Success
    // Message 1 arrives 5 ms after EAP-Success, before the PMK: no Message 2, frame kept (G5).
    nowMs += 5;
    ieee80211_recv_4way_msg1(&ic, msg1(1, false), &ni);
    assert(msg2Sent == 0 && ieee80211_msg1_stash.valid);
    // WCL installs the 64-byte MSK 300 ms later (G1): cached under SHA256-802.1X, Message 1 answered once.
    nowMs += 300;
    auto msk = wclKey(APPLE80211_CIPHER_MSK, 64, 0x77);
    int traces = traceCount;
    assert(wif.installWCLKey(&msk) == kIOReturnSuccess && traceCount == traces + 1);
    memset(pmk32, 0x77, 32);
    assert(msg2Sent == 1 && memcmp(msg2Pmk, pmk32, 32) == 0 && msg2Replay == 1 && "answered with the new PMK");
    assert(!ieee80211_msg1_stash.valid);
    // The AP's own retransmission (higher replay counter) is still answered normally.
    ieee80211_recv_4way_msg1(&ic, msg1(2, false), &ni);
    assert(msg2Sent == 2 && memcmp(msg2Pmk, pmk32, 32) == 0);

    // 3. Without the G6 drop, the stale PMK would have answered at once (wrong MIC at the AP).
    freshNode(ic, ni, IEEE80211_AKM_8021X);
    assert(joinCachesPmk(&ic, join) == kIOReturnSuccess);
    ieee80211_recv_4way_msg1(&ic, msg1(1, false), &ni);
    memset(pmk32, 0x11, 32);
    assert(msg2Sent == 1 && memcmp(msg2Pmk, pmk32, 32) == 0 && "the hazard G6 removes");
    // ...but a fast reconnect (no EAP; Message 1 names the cached PMKID) still uses the cached PMK.
    freshNode(ic, ni, IEEE80211_AKM_8021X);
    assert(joinCachesPmk(&ic, join) == kIOReturnSuccess);
    ieee80211_recv_4way_msg1(&ic, msg1(1, true, ieee80211_pmksa_find(&ic, &ni, nullptr)->pmk_pmkid), &ni);
    assert(msg2Sent == 1 && memcmp(msg2Pmk, pmk32, 32) == 0 && "PMK caching still works");
    // An AP that skips Request/Identity (it kept the identity from before) and goes straight to the
    // method: only EAP-Success can drop the stale PMK before Message 1.
    freshNode(ic, ni, IEEE80211_AKM_8021X);
    assert(joinCachesPmk(&ic, join) == kIOReturnSuccess);
    { mbuf m = eap(1, 25); ieee80211_eapol_rx_note(&ic, &ni, &m); assert(countPmk(ic) == 2); }
    { mbuf m = eap(3, 0); ieee80211_eapol_rx_note(&ic, &ni, &m); assert(countPmk(ic) == 0 && "EAP-Success (code 3) drops it"); }
    ieee80211_recv_4way_msg1(&ic, msg1(1, false), &ni);
    assert(msg2Sent == 0 && ieee80211_msg1_stash.valid);
    freshNode(ic, ni, IEEE80211_AKM_8021X);
    assert(joinCachesPmk(&ic, join) == kIOReturnSuccess);
    // EAP-Failure does not drop the cache; a short or non-EAP frame changes nothing.
    { mbuf m = eap(4, 0); ieee80211_eapol_rx_note(&ic, &ni, &m); assert(countPmk(ic) == 2); }
    { mbuf m = eap(1, 1); m.len = 20; ieee80211_eapol_rx_note(&ic, &ni, &m); assert(countPmk(ic) == 2); }
    { mbuf m = eap(1, 1); m.data[15] = 3; ieee80211_eapol_rx_note(&ic, &ni, &m); assert(countPmk(ic) == 2); }

    // 4. The stash is answered only while fresh, only for the same AP, and only once.
    freshNode(ic, ni, IEEE80211_AKM_8021X);
    ieee80211_recv_4way_msg1(&ic, msg1(1, false), &ni);
    nowMs += 2500;   // the PMK comes too late: no replay, the AP's retransmission will do
    { auto k = wclKey(APPLE80211_CIPHER_MSK, 64, 0x33); assert(wif.installWCLKey(&k) == kIOReturnSuccess); }
    assert(msg2Sent == 0);
    freshNode(ic, ni, IEEE80211_AKM_8021X);
    ieee80211_recv_4way_msg1(&ic, msg1(1, false), &ni);
    memcpy(ni.ni_macaddr, kOtherAp, 6); memcpy(ni.ni_bssid, kOtherAp, 6);   // roamed before the PMK came
    { auto k = wclKey(APPLE80211_CIPHER_PMK, 32, 0x44); assert(wif.installWCLKey(&k) == kIOReturnSuccess); }
    assert(msg2Sent == 0 && "a Message 1 from another AP is never answered");
    freshNode(ic, ni, IEEE80211_AKM_8021X);
    ieee80211_recv_4way_msg1(&ic, msg1(1, false), &ni);
    { mbuf m = eap(1, 1); ieee80211_eapol_rx_note(&ic, &ni, &m); }   // EAP restarted: the old Message 1 goes
    { auto k = wclKey(APPLE80211_CIPHER_PMK, 32, 0x44); assert(wif.installWCLKey(&k) == kIOReturnSuccess); }
    assert(msg2Sent == 0);

    // 5. installWCLKey refusals are unchanged: wrong lengths, other ciphers, outside RUN, other BSSID.
    freshNode(ic, ni, IEEE80211_AKM_8021X);
    for (uint32_t len : {0u, 16u, 31u, 33u, 65u}) { auto k = wclKey(APPLE80211_CIPHER_PMK, len, 1); assert(wif.installWCLKey(&k) == kIOReturnBadArgument); }
    { auto k = wclKey(APPLE80211_CIPHER_MSK, 65, 1); assert(wif.installWCLKey(&k) == kIOReturnBadArgument); }
    { auto k = wclKey(3, 16, 1); assert(wif.installWCLKey(&k) == kIOReturnBadArgument); }
    { auto k = wclKey(APPLE80211_CIPHER_PMK, 32, 1); memcpy(k.key_ea.octet, kOtherAp, 6); assert(wif.installWCLKey(&k) == kIOReturnBadArgument); }
    ic.ic_state = IEEE80211_S_SCAN;
    { auto k = wclKey(APPLE80211_CIPHER_PMK, 32, 1); assert(wif.installWCLKey(&k) == kIOReturnNotReady); }
    assert(countPmk(ic) == 0);

    puts("enterprise_v2_join_sim: personal unchanged; EAP drops the stale PMK; early Message 1 answered "
         "once with the new 64-byte MSK's PMK; stash fresh/same-AP/once (host)");
    return 0;
}
'''

with tempfile.TemporaryDirectory(prefix="enterprise-v2-sim-") as directory:
    cpp = Path(directory) / "sim.cpp"
    exe = Path(directory) / "sim"
    cpp.write_text(program)
    subprocess.run(["xcrun", "clang++", "-std=c++17", "-Wno-unused-function", "-I" + str(root / "include"),
                    "-I" + str(root / "AirportItlwm" / "WCL"), "-fsanitize=address,undefined",
                    str(cpp), "-o", str(exe)], check=True)
    subprocess.run([str(exe)], check=True)
