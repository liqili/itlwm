"""Where a received EAPOL frame goes, and when a cached PMK goes stale (plans G6/G8).

Cuts the real PAE-delivery decision out of ieee80211_enqueue_data and the real PMKSA cache
functions out of ieee80211_crypto.c, and runs them three ways the way the builds do:
-DAIRPORT_WCL, -DIO80211FAMILY_V2 and -DUSE_APPLE_SUPPLICANT. The two modern flavors count
the frame and, on a full EAP (Request/Identity or Success), mark the BSS's cached PMK stale;
under USE_APPLE_SUPPLICANT the whole block is compiled out, the Ventura kext unchanged.
"""
from pathlib import Path
import subprocess
import tempfile

root = Path(__file__).resolve().parents[1]
input_c = (root / "itl80211/openbsd/net80211/ieee80211_input.c").read_text()
crypto_c = (root / "itl80211/openbsd/net80211/ieee80211_crypto.c").read_text()
diag = (root / "include/EnterpriseDiag.hpp").read_text()
pmkh = (root / "include/EnterprisePMK.hpp").read_text()


def block(text, sig):
    opening = text.index("{", text.index(sig))
    depth = 1
    end = opening + 1
    while depth:
        depth += (text[end] == "{") - (text[end] == "}")
        end += 1
    return text[opening:end]


# The PAE branch of enqueue_data: RSN is on, the frame is EAPOL; deliver and count.
start = input_c.index("        if ((ic->ic_flags & IEEE80211_F_RSNON) &&")
end = input_c.index("#endif\n        } else {", start) + len("#endif\n        }")
pae_body = input_c[start:end]

add_body = block(crypto_c, "ieee80211_pmksa_add(struct ieee80211com *ic,")
find_body = block(crypto_c, "ieee80211_pmksa_find(struct ieee80211com *ic,")
void_block = block(crypto_c, "ieee80211_pmksa_invalidate(struct ieee80211com *ic,")
# OpenBSD malloc takes flags; the host malloc does not.
add_body = add_body.replace("malloc(sizeof(*pmk), 0, 0)", "malloc(sizeof(*pmk))")

STUBS = r'''
#include <cassert>
#include <cstdio>
#include <cstring>
#include <cstdint>
#include <cstdlib>
#include <sys/queue.h>
#include <arpa/inet.h>
''' + diag + pmkh + r'''
// ---- net80211 stubs ----
#define IEEE80211_ADDR_LEN 6
#define IEEE80211_PMK_LEN 32
#define IEEE80211_PMKID_LEN 16
#define IEEE80211_F_RSNON 0x40
#define IEEE80211_ADDR_EQ(a, b) (memcmp(a, b, IEEE80211_ADDR_LEN) == 0)
#define IEEE80211_ADDR_COPY(d, s) memcpy(d, s, IEEE80211_ADDR_LEN)
enum ieee80211_akm { IEEE80211_AKM_8021X = 1, IEEE80211_AKM_PSK = 2,
    IEEE80211_AKM_SHA256_8021X = 4 };
[[maybe_unused]] static bool ieee80211_is_8021x_akm(ieee80211_akm akm) {
    return akm == IEEE80211_AKM_8021X || akm == IEEE80211_AKM_SHA256_8021X;
}
struct ieee80211_pmk {
    enum ieee80211_akm pmk_akm;
    uint8_t pmk_macaddr[IEEE80211_ADDR_LEN];
    uint8_t pmk_key[IEEE80211_PMK_LEN];
    uint8_t pmk_pmkid[IEEE80211_PMKID_LEN];
    uint32_t pmk_lifetime;
#ifndef USE_APPLE_SUPPLICANT
    int pmk_stale;
#endif
    TAILQ_ENTRY(ieee80211_pmk) pmk_next;
};
struct ieee80211_node { uint8_t ni_macaddr[IEEE80211_ADDR_LEN]; uint32_t ni_rsnakms = 1; };
struct NetStat { uint32_t inputPackets; };
struct Ifnet { NetStat *netStat; void *if_bpf; };
struct ieee80211com {
    uint8_t ic_myaddr[6];
    uint64_t ic_flags = IEEE80211_F_RSNON;
    Ifnet *ic_ifp;
    TAILQ_HEAD(, ieee80211_pmk) ic_pmksa;
#ifndef USE_APPLE_SUPPLICANT
    bool ic_wcl_enterprise = false;
    ItlEnterprise::Diag ic_enterprise;
#endif
};
// ---- mbuf and delivery stubs ----
struct Mbuf { uint8_t data[512]; uint32_t len; };
typedef Mbuf *mbuf_t;
struct mbuf_list { uint32_t count; };
#define MBUF_DONTWAIT 1
static unsigned mlCount = 0, eapolCount = 0;
#define ETHERTYPE_PAE 0x888e
struct ether_header { uint8_t ether_dhost[6]; uint8_t ether_shost[6]; uint16_t ether_type; };
#define mtod(m, T) ((T)(m)->data)
#define mbuf_len(m) ((m)->len)
#define mbuf_pkthdr_len(m) ((m)->len)
[[maybe_unused]] static int mbuf_pullup(mbuf_t *m, uint32_t len) { (void)m; (void)len; return 0; }
[[maybe_unused]] static int mbuf_dup(mbuf_t m, int how, mbuf_t *out) {
    (void)how;
    mbuf_t c = new Mbuf();
    memcpy(c->data, m->data, m->len);
    c->len = m->len;
    *out = c;
    return 0;
}
static void ml_enqueue(mbuf_list *ml, mbuf_t m) { (void)ml; delete m; mlCount++; }
[[maybe_unused]] static void ieee80211_eapol_key_input(ieee80211com *, mbuf_t m, ieee80211_node *) {
    eapolCount++; delete m;
}
static void ieee80211_derive_pmkid(ieee80211_akm, const uint8_t *, const uint8_t *,
                                    const uint8_t *, uint8_t *pmkid) { memset(pmkid, 0x7e, 16); }
[[maybe_unused]] static void XYLog(...) {}
'''

FUNCS = r'''
struct ieee80211_pmk;
#ifndef USE_APPLE_SUPPLICANT
static void ieee80211_pmksa_invalidate(ieee80211com *, const uint8_t *);
#endif
static struct ieee80211_pmk *ieee80211_pmksa_find(ieee80211com *, struct ieee80211_node *,
                                                   const uint8_t *);
static void handlePae(ieee80211com *ic, mbuf_t m, struct ieee80211_node *ni,
                      struct mbuf_list *ml)
{
    struct ether_header *eh = mtod(m, struct ether_header *);
    Ifnet *ifp = ic->ic_ifp;
    mbuf_t m2 = NULL;
    (void)m2;
    (void)ni;
''' + pae_body.replace("ifp->netStat->inputPackets++;", "ifp->netStat->inputPackets++;") + r'''
}
static struct ieee80211_pmk *ieee80211_pmksa_add(struct ieee80211com *ic,
    enum ieee80211_akm akm, const uint8_t *macaddr, const uint8_t *key, uint32_t lifetime)
''' + add_body + r'''
[[maybe_unused]] static struct ieee80211_pmk *ieee80211_pmksa_find(struct ieee80211com *ic,
    struct ieee80211_node *ni, const uint8_t *pmkid)
''' + find_body + r'''
#ifndef USE_APPLE_SUPPLICANT
static void ieee80211_pmksa_invalidate(struct ieee80211com *ic, const uint8_t *macaddr)
''' + void_block + r'''
#endif
'''

MAIN = r'''
// An EAPOL frame as received past the Ethernet header: header, then the EAP body.
static mbuf_t eapolFrame(uint8_t type, uint8_t code, uint8_t eapType) {
    mbuf_t m = new Mbuf();
    ether_header *eh = (ether_header *)m->data;
    memset(m->data, 0, sizeof(*eh));
    eh->ether_type = htons(ETHERTYPE_PAE);
    uint8_t *p = m->data + sizeof(*eh);
    p[1] = type;                    // EAPOL packet type
    p[4] = code;                   // EAP code
    p[8] = eapType;                // EAP type
    m->len = sizeof(*eh) + 9;
    return m;
}
#ifndef USE_APPLE_SUPPLICANT
static int pmkStale(ieee80211com *ic) {
    struct ieee80211_pmk *pmk = TAILQ_FIRST(&ic->ic_pmksa);
    return pmk->pmk_stale;
}
#endif
int main() {
#ifdef USE_APPLE_SUPPLICANT
    const char *label = "apple";
#else
    const char *label =
#if defined(AIRPORT_WCL)
        "wcl";
#else
        "v2";
#endif
#endif
    ieee80211com ic;
    Ifnet ifnet; NetStat stat; ifnet.netStat = &stat; ic.ic_ifp = &ifnet;
    TAILQ_INIT(&ic.ic_pmksa);
    ieee80211_node ni;
    memcpy(ni.ni_macaddr, "\x01\x02\x03\x04\x05\x06", 6);
    ni.ni_rsnakms = IEEE80211_AKM_SHA256_8021X;
#if defined(AIRPORT_WCL)
    ic.ic_wcl_enterprise = true;
#endif
    uint8_t key[32]; memset(key, 0x5c, 32);
    ieee80211_pmksa_add(&ic, IEEE80211_AKM_SHA256_8021X, ni.ni_macaddr, key, 0);

    struct mbuf_list ml;
    mlCount = eapolCount = 0;
    // The EAP conversation: the supplicant starts (Request/Identity), then finishes (Success);
    // each marks the cached PMK stale. A Response or an EAPOL-Key never does.
    handlePae(&ic, eapolFrame(0, 1, 1), &ni, &ml);     // Request/Identity
    handlePae(&ic, eapolFrame(0, 2, 1), &ni, &ml);     // Response/Identity
    handlePae(&ic, eapolFrame(3, 0, 0), &ni, &ml);     // Key
    handlePae(&ic, eapolFrame(0, 4, 0), &ni, &ml);      // Success
#ifdef USE_APPLE_SUPPLICANT
    assert(mlCount == 4 && eapolCount == 0 && "the native supplicant takes every EAPOL frame");
#else
    assert(ic.ic_enterprise.rx[0] == 3 && "three EAP packets counted");
    assert(ic.ic_enterprise.rx[3] == 1 && "the Key frame counted");
    assert(ic.ic_enterprise.staleMarks == 2 && "Request/Identity and Success mark stale");
    assert(pmkStale(&ic) == 1 && "the cached PMK is stale");
    // Enterprise: every EAPOL frame is answered, and a copy reaches user space.
    assert(mlCount == 4 && eapolCount == 4);
    // A fresh install clears the mark; the handshake can find the PMK again.
    ieee80211_pmksa_add(&ic, IEEE80211_AKM_SHA256_8021X, ni.ni_macaddr, key, 0);
    assert(pmkStale(&ic) == 0 && ieee80211_pmksa_find(&ic, &ni, nullptr) != nullptr);
    // A personal AKM never sees a user-space copy off this path (V2), and WCL delivers anyway.
    ni.ni_rsnakms = IEEE80211_AKM_PSK;
    mlCount = eapolCount = 0;
    handlePae(&ic, eapolFrame(0, 1, 1), &ni, &ml);
#if defined(AIRPORT_WCL)
    assert(mlCount == 1 && eapolCount == 1);
#else
    assert(mlCount == 0 && eapolCount == 1 && "personal traffic never reaches the supplicant queue");
#endif
#endif
    // Not EAPOL: straight to the network stack, nothing counted.
    mlCount = eapolCount = 0;
    mbuf_t ip = new Mbuf();
    ((ether_header *)ip->data)->ether_type = htons(0x0800);
    ip->len = 60;
    if (!((ic.ic_flags & IEEE80211_F_RSNON) &&
          ((ether_header *)ip->data)->ether_type == htons(ETHERTYPE_PAE)))
        ml_enqueue(&ml, ip);
    else
        delete ip;
    assert(mlCount == 1 && eapolCount == 0);
    while (ieee80211_pmk *pmk = TAILQ_FIRST(&ic.ic_pmksa)) {
        TAILQ_REMOVE(&ic.ic_pmksa, pmk, pmk_next);
        free(pmk);
    }
    printf("enterprise_eapol_path: %s delivers %s, full EAP marks stale %s (host)\n", label,
#ifdef USE_APPLE_SUPPLICANT
           "ml only", "never");
#else
           "ml + key input", "on Request/Identity and Success");
#endif
}
'''

program = STUBS + FUNCS + MAIN
with tempfile.TemporaryDirectory(prefix="enterprise-eapol-path-") as directory:
    cpp = Path(directory) / "test.cpp"
    exe = Path(directory) / "test"
    cpp.write_text(program)
    for label, flag in (("wcl", "-DAIRPORT_WCL"), ("v2", "-DIO80211FAMILY_V2"),
                        ("apple", "-DUSE_APPLE_SUPPLICANT")):
        subprocess.run(["clang++", "-std=c++14", "-Wall", "-Wextra", "-DIEEE80211_STA_ONLY", flag,
                        "-I", str(root / "include"),
                        "-fsanitize=address,undefined", str(cpp), "-o", str(exe) + "-" + label],
                       check=True)
        subprocess.run([str(exe) + "-" + label], check=True)
