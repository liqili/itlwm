"""One simulated WPA2-Enterprise join, end to end, through the real decision code.

No firmware, RF, or eapolclient. The frames and the supplicant's PMK handoff are simulated; every
decision is the production code, cut from its file the way the other tests cut bodies and run as the
Tahoe WCL build (-DAIRPORT_WCL):
  join request   -> AirportWCL::classifyLegacyAuth / planWpaJoin     (WCL.hpp, G4)
  RUN            -> ieee80211_run_raises_link                        (ieee80211_proto.c, G7)
  EAP on PAE    -> ieee80211_enqueue_data's branch + ItlEnterprise::Diag (G6/G8)
  PMK install   -> validCipherKey / pmkFromKey / pmksa_add           (WCL.hpp G1, crypto.c G3)
  Message 1     -> ieee80211_recv_4way_msg1, stash, answer_stashed   (pae_input.c G5)
The personal side of the same machine is run at the end: the link stays down until the handshake finishes.
"""
from pathlib import Path
import subprocess
import tempfile

root = Path(__file__).resolve().parents[1]
proto_c = (root / "itl80211/openbsd/net80211/ieee80211_proto.c").read_text()
pae_c = (root / "itl80211/openbsd/net80211/ieee80211_pae_input.c").read_text()
input_c = (root / "itl80211/openbsd/net80211/ieee80211_input.c").read_text()
crypto_c = (root / "itl80211/openbsd/net80211/ieee80211_crypto.c").read_text()


def block(text, sig):
    opening = text.index("{", text.index(sig))
    depth = 1
    end = opening + 1
    while depth:
        depth += (text[end] == "{") - (text[end] == "}")
        end += 1
    return text[opening:end]


run_body = block(proto_c, "\nieee80211_run_raises_link(struct ieee80211com *ic,")
recv_body = block(pae_c, "\nieee80211_recv_4way_msg1(struct ieee80211com *ic,")
answer_body = block(pae_c, "\nieee80211_answer_stashed_msg1(struct ieee80211com *ic,")
add_body = block(crypto_c, "ieee80211_pmksa_add(struct ieee80211com *ic,")
find_body = block(crypto_c, "ieee80211_pmksa_find(struct ieee80211com *ic,")
void_body = block(crypto_c, "ieee80211_pmksa_invalidate(struct ieee80211com *ic,")
add_body = add_body.replace("malloc(sizeof(*pmk), 0, 0)", "malloc(sizeof(*pmk))")

start = input_c.index("        if ((ic->ic_flags & IEEE80211_F_RSNON) &&")
end = input_c.index("#endif\n        } else {", start) + len("#endif\n        }")
pae_body = input_c[start:end]

STUBS = r'''
#include <WCL.hpp>
#include <cassert>
#include <cstdio>
#include <cstring>
#include <cstdint>
#include <cstdlib>
#include <sys/queue.h>
#include <arpa/inet.h>
#include <EnterpriseDiag.hpp>
#include <EnterprisePMK.hpp>
#include <EAPOLMsg1Stash.hpp>
using AirportWCL::classifyLegacyAuth;
using AirportWCL::planWpaJoin;
using AirportWCL::validCipherKey;
using AirportWCL::pmkFromKey;
using AirportWCL::LegacyAuth;
using AirportWCL::JoinRequest;

// ---- net80211 constants the bodies read ----
#define IEEE80211_ADDR_LEN 6
#define IEEE80211_PMK_LEN 32
#define IEEE80211_PMKID_LEN 16
#define IEEE80211_F_RSNON 0x40
#define IEEE80211_ADDR_EQ(a, b) (memcmp(a, b, IEEE80211_ADDR_LEN) == 0)
#define IEEE80211_ADDR_COPY(d, s) memcpy(d, s, IEEE80211_ADDR_LEN)
#define IEEE80211_PROTO_RSN 2
#define IEEE80211_NODE_PMK (1u << 4)
#define IEEE80211_NODE_RSN_NEW_PTK (1u << 9)
#define IEEE80211_NODE_QOS 0
#define ETHERTYPE_PAE 0x888e
#define MBUF_DONTWAIT 1
enum ieee80211_akm { IEEE80211_AKM_NONE = 0, IEEE80211_AKM_8021X = 1, IEEE80211_AKM_PSK = 2,
    IEEE80211_AKM_SHA256_8021X = 4 };
#define RSNA_SUPP_INITIALIZE 0
#define SAE_STATE_ACCEPTED 8
#define IFF_DEBUG 0x4
#define EAPOL_KEY_NONCE_LEN 32
#define IEEE80211_ELEMID_VENDOR 221
#define IEEE80211_KDE_PMKID 1
static const uint8_t IEEE80211_OUI[3] = {0, 0xf2, 2};
[[maybe_unused]] static bool ieee80211_is_8021x_akm(ieee80211_akm akm) {
    return (unsigned(akm) & (IEEE80211_AKM_8021X | IEEE80211_AKM_SHA256_8021X)) != 0;
}
#define BE_READ_8(p)  ((uint64_t)(p)[0] << 56 | (uint64_t)(p)[1] << 48 | (uint64_t)(p)[2] << 40 | \
    (uint64_t)(p)[3] << 32 | (uint64_t)(p)[4] << 24 | (uint64_t)(p)[5] << 16 | \
    (uint64_t)(p)[6] << 8 | (p)[7])
#define BE_READ_2(p)  ((uint16_t)((p)[0] << 8 | (p)[1]))
#define DPRINTF(x)
#define XYLog(...)
#define ether_sprintf(x) (const char *)""
static int arc4random_dummy = 0;
#define arc4random_buf(b, n) (memset(b, ++arc4random_dummy, n))

struct ieee80211_ptk { uint8_t kck[16], kek[16], tk[32]; };
struct ieee80211_eapol_key { uint8_t version, type, len[2], desc, info[2], keylen[2],
    replaycnt[8], nonce[32], iv[16], rsc[8], reserved[8], mic[16], paylen[2];
} __attribute__((packed));
static_assert(sizeof(ieee80211_eapol_key) == 99, "the fixed EAPOL-Key header");
struct ieee80211_pmk {
    enum ieee80211_akm pmk_akm;
    uint8_t pmk_macaddr[IEEE80211_ADDR_LEN];
    uint8_t pmk_key[IEEE80211_PMK_LEN];
    uint8_t pmk_pmkid[IEEE80211_PMKID_LEN];
    uint32_t pmk_lifetime;
    int pmk_stale;
    TAILQ_ENTRY(ieee80211_pmk) pmk_next;
};
struct NetStat { uint32_t inputPackets; };
struct Ifnet { NetStat *netStat; void *if_bpf; };
struct ieee80211com {
    int ic_opmode = 1;
    uint64_t ic_flags = 0;
    unsigned ic_rsnprotos = IEEE80211_PROTO_RSN;
    uint8_t ic_nonce[32], ic_psk[32], ic_myaddr[6];
    struct { int if_flags; const char *if_xname; } ic_if;
    struct { uint32_t is_rx_eapol_replay; } ic_stats;
    Ifnet *ic_ifp;
    TAILQ_HEAD(, ieee80211_pmk) ic_pmksa;
    bool ic_wcl_enterprise = false;
    ItlEnterprise::Diag ic_enterprise;
    ItlEAPOL::Msg1Stash ic_eapol_msg1;
};
struct ieee80211_node {
    uint8_t ni_macaddr[IEEE80211_ADDR_LEN], ni_pmk[IEEE80211_PMK_LEN], ni_nonce[32];
    unsigned ni_flags = 0;
    uint32_t ni_rsnakms = 0, ni_rsnprotos = 0, ni_supported_rsnakms = 0;
    uint64_t ni_replaycnt = 0;
    uint8_t ni_replaycnt_ok = 0, ni_port_valid = 0;
    int ni_rsn_supp_state = 1;
    struct { int sae_state; uint8_t sae_pmk[32]; } ni_sae;
};
[[maybe_unused]] static bool ieee80211_node_allow_wpa3(ieee80211com *, ieee80211_node *) { return false; }
static void ieee80211_derive_ptk(ieee80211_akm, const uint8_t *, const uint8_t *, const uint8_t *,
                                  const uint8_t *, const uint8_t *, ieee80211_ptk *) {}
// Deterministic like the real one — same key and addresses, same PMKID — so the PMKID the
// install derives into the cache is the one the AP puts in its Message 1.
static void ieee80211_derive_pmkid(ieee80211_akm, const uint8_t *key, const uint8_t *aa,
                                    const uint8_t *sa, uint8_t *pmkid) {
    for (int i = 0; i < 16; ++i) pmkid[i] = key[i] ^ aa[i % 6] ^ sa[(i + 3) % 6];
}

// ---- mbuf and delivery: what the PAE branch touches ----
struct Mbuf { uint8_t data[512]; uint32_t len; };
typedef Mbuf *mbuf_t;
struct mbuf_list { uint32_t count; };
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
static uint32_t mlCount = 0, eapolCount = 0, msg2Count = 0;
static uint64_t lastMsg2Replay = 0;
static void ml_enqueue(mbuf_list *ml, mbuf_t m) { (void)ml; delete m; mlCount++; }
[[maybe_unused]] static void ieee80211_eapol_key_input(ieee80211com *, mbuf_t m, ieee80211_node *) {
    eapolCount++; delete m;
}
// The Message 2 the recv body would put on the wire: counted, replay counter remembered.
static void countMsg2(ieee80211com *ic, uint8_t replaycnt) {
    msg2Count++; lastMsg2Replay = replaycnt;
    ic->ic_enterprise.noteTx(ItlEnterprise::EventKey);   // the Message 2 goes out (G8)
}
static uint32_t nowMs = 1000;
static uint32_t itlUptimeMs() { return nowMs; }
'''

FUNCS = r'''
struct ieee80211_pmk;
static void ieee80211_pmksa_invalidate(ieee80211com *, const uint8_t *);
static struct ieee80211_pmk *ieee80211_pmksa_find(ieee80211com *, struct ieee80211_node *,
                                                   const uint8_t *);
static int ieee80211_run_raises_link(ieee80211com *ic, struct ieee80211_node *ni)
''' + run_body + r'''
static void handlePae(ieee80211com *ic, mbuf_t m, struct ieee80211_node *ni,
                      struct mbuf_list *ml)
{
    struct ether_header *eh = mtod(m, struct ether_header *);
    Ifnet *ifp = ic->ic_ifp;
    mbuf_t m2 = NULL;
    (void)m2;
''' + pae_body.replace("ifp->netStat->inputPackets++;", "ifp->netStat->inputPackets++;") + r'''
}
static struct ieee80211_pmk *ieee80211_pmksa_add(struct ieee80211com *ic,
    enum ieee80211_akm akm, const uint8_t *macaddr, const uint8_t *key, uint32_t lifetime)
''' + add_body + r'''
[[maybe_unused]] static struct ieee80211_pmk *ieee80211_pmksa_find(struct ieee80211com *ic,
    struct ieee80211_node *ni, const uint8_t *pmkid)
''' + find_body + r'''
static void ieee80211_pmksa_invalidate(struct ieee80211com *ic, const uint8_t *macaddr)
''' + void_body + r'''
static void ieee80211_recv_4way_msg1(ieee80211com *ic, struct ieee80211_eapol_key *key,
                                      struct ieee80211_node *ni)
''' + recv_body.replace("(void)ieee80211_send_4way_msg2(ic, ni, key->replaycnt, &tptk);",
                       "countMsg2(ic, key->replaycnt[7]);") + r'''
static void ieee80211_answer_stashed_msg1(ieee80211com *ic, struct ieee80211_node *ni)
''' + answer_body + r'''
// A Message 1 as the AP sends it: fixed header, ANonce, one PMKID KDE (PMKID from byte 6).
static void makeMsg1(ieee80211_eapol_key *k, uint8_t replaycnt, const uint8_t *pmkid) {
    memset(k, 0, sizeof(*k) + 22);
    k->version = 1; k->type = 3;   // EAPOL-Key
    k->desc = 2;                    // IEEE 802.1X key descriptor
    k->info[1] = 0x80 | 0x20;     // KeyACK | Secure
    k->replaycnt[7] = replaycnt;
    for (int i = 0; i < 32; ++i) k->nonce[i] = uint8_t(0xA0 + i);
    k->paylen[1] = 22;
    uint8_t *kde = (uint8_t *)&k[1];
    kde[0] = 221; kde[1] = 20;
    kde[2] = 0; kde[3] = 0xf2; kde[4] = 2; kde[5] = 1;   // OUI + KDE type PMKID
    memcpy(kde + 6, pmkid, 16);
}
// An EAP frame past the Ethernet header, as the supplicant receives it off the wire.
static mbuf_t eapFrame(uint8_t type, uint8_t code, uint8_t eapType) {
    mbuf_t m = new Mbuf();
    ether_header *eh = (ether_header *)m->data;
    memset(m->data, 0, sizeof(*eh));
    eh->ether_type = htons(ETHERTYPE_PAE);
    uint8_t *p = m->data + sizeof(*eh);
    p[1] = type; p[4] = code; p[8] = eapType;
    m->len = sizeof(*eh) + 9;
    return m;
}
'''

MAIN = r'''
int main() {
    ieee80211com ic;
    Ifnet ifnet; NetStat stat; ifnet.netStat = &stat; ic.ic_ifp = &ifnet;
    TAILQ_INIT(&ic.ic_pmksa);
    ieee80211_node ni;
    memcpy(ni.ni_macaddr, "\x01\x02\x03\x04\x05\x06", 6);
    memcpy(ic.ic_myaddr, "\x0a\x0b\x0c\x0d\x0e\x0f", 6);
    struct mbuf_list ml;
    // The PMKID the AP's Message 1 will carry: the same one the install derives into the cache.
    uint8_t pmkid[16];
    uint8_t msg1Buf[sizeof(ieee80211_eapol_key) + 22];
    ieee80211_eapol_key *msg1 = (ieee80211_eapol_key *)msg1Buf;

    // 1. macOS hands the join over: WPA2-Enterprise SHA256, PEAP. WCL classifies and plans.
    JoinRequest j = {};
    j.lowerAuth = 1;                       // OPENSYSTEM
    j.upperAuth = (1u << 2) | (1u << 11);  // WPA2 | SHA256-802.1X
    assert(classifyLegacyAuth(j) == LegacyAuth::Enterprise);
    auto plan = planWpaJoin(j.upperAuth, false);
    ic.ic_enterprise.authUpper = j.upperAuth;
    ic.ic_wcl_enterprise = true;

    // 2. The association completes: RSN is on, no keys yet. The AP took SHA256-802.1X out of the
    //    two the plan offered, so the node's AKM is that one bit — the cache must follow it (G3).
    ic.ic_flags |= IEEE80211_F_RSNON;
    ni.ni_rsnakms = IEEE80211_AKM_SHA256_8021X;
    ni.ni_rsnprotos = plan.protos;
    ni.ni_port_valid = 0;

    // 3. RUN: the link goes up right away because this is 802.1X (G7) — eapolclient's EAP frames
    //    need the output thread before any key exists.
    // Bits 2|11 mean the AP offers WPA2-8021X and WPA2-SHA256-8021X: both AKMs, RSN only.
    assert(plan.akms == (IEEE80211_AKM_8021X | IEEE80211_AKM_SHA256_8021X) &&
           plan.protos == IEEE80211_PROTO_RSN && "the plan is both enterprise AKMs over RSN");
    assert(ieee80211_run_raises_link(&ic, &ni) && "enterprise raises the link at RUN");

    // 4. EAP runs on the PAE ethertype. An old cached PMK for this BSS is in the cache;
    //    EAP-Request/Identity marks it stale, and every EAPOL frame reaches user space (G8/G6).
    uint8_t staleKey[32]; memset(staleKey, 0x33, 32);
    ieee80211_pmksa_add(&ic, IEEE80211_AKM_SHA256_8021X, ni.ni_macaddr, staleKey, 0);
    mlCount = eapolCount = 0;
    handlePae(&ic, eapFrame(0, 1, 1), &ni, &ml);   // Request/Identity
    assert(mlCount == 1 && eapolCount == 1);
    assert(ic.ic_enterprise.staleMarks == 1 && TAILQ_FIRST(&ic.ic_pmksa)->pmk_stale == 1);
    handlePae(&ic, eapFrame(0, 2, 1), &ni, &ml);   // Response/Identity
    assert(ic.ic_enterprise.staleMarks == 1 && "a Response marks nothing");

    // 5. The supplicant finishes EAP and hands the WCL a 64-byte MSK (G1). It is valid, the PMK
    //    is its first 32 bytes, and it is cached under the negotiated SHA256 AKM (G3) — not the
    //    old hardcoded 8021X.
    uint8_t msk[64]; for (unsigned i = 0; i < 64; ++i) msk[i] = uint8_t(i + 7);
    assert(validCipherKey(9 /*MSK*/, 64, 0, 0, 0));
    uint8_t pmk[32];
    assert(pmkFromKey(9, msk, 64, pmk) && memcmp(pmk, msk, 32) == 0);
    auto installed = ieee80211_pmksa_add(&ic, (enum ieee80211_akm)ItlEnterprise::pmkAkms(ni.ni_rsnakms),
                                          ni.ni_macaddr, pmk, 0);
    assert(installed != nullptr);
    ic.ic_enterprise.noteKeyInstall(9, 64, 0, ItlEnterprise::pmkAkms(ni.ni_rsnakms));
    assert(ic.ic_enterprise.akms == IEEE80211_AKM_SHA256_8021X &&
           installed->pmk_akm == IEEE80211_AKM_SHA256_8021X &&
           "cached under the negotiated SHA256 AKM, not the old hardcoded 8021X");
    // The regression that motivated G3, shown in the other direction: the same PMK cached under
    // plain 8021X — what the old Sonoma code did — is not found for this node.
    ieee80211_pmksa_invalidate(&ic, ni.ni_macaddr);       // retire the good one
    auto bogus = ieee80211_pmksa_add(&ic, IEEE80211_AKM_8021X, ni.ni_macaddr, pmk, 0);
    assert(ieee80211_pmksa_find(&ic, &ni, nullptr) == nullptr && "8021X under SHA256 is never found");
    TAILQ_REMOVE(&ic.ic_pmksa, bogus, pmk_next);
    free(bogus);
    // Put the good one back: install clears the stale mark, and the handshake finds it again (G6).
    installed = ieee80211_pmksa_add(&ic, IEEE80211_AKM_SHA256_8021X, ni.ni_macaddr, pmk, 0);
    assert(installed->pmk_stale == 0 &&
           ieee80211_pmksa_find(&ic, &ni, nullptr) != nullptr && "the SHA256 node finds its PMK");

    // 6. EAP-Success reaches the supplicant too, and it marks the cache stale for the next run (G6).
    handlePae(&ic, eapFrame(0, 4, 0), &ni, &ml);   // Success
    assert(ic.ic_enterprise.staleMarks == 2 && "Success also marks stale");
    assert(installed->pmk_stale == 1);

    // 7. The AP's Message 1 arrives milliseconds after Success, while net80211 hasn't got the
    //    PMK yet: the cache is emptied to model that instant. No PMK, no Message 2; the frame
    //    is stashed with the PMKID it carries (G5).
    ieee80211_pmksa_add(&ic, IEEE80211_AKM_SHA256_8021X, ni.ni_macaddr, pmk, 0);
    memcpy(pmkid, installed->pmk_pmkid, sizeof(pmkid));
    while (ieee80211_pmk *p = TAILQ_FIRST(&ic.ic_pmksa)) {   // "not installed in net80211 yet"
        TAILQ_REMOVE(&ic.ic_pmksa, p, pmk_next);
        free(p);
    }
    makeMsg1(msg1, 1, pmkid);
    msg2Count = 0;
    ieee80211_recv_4way_msg1(&ic, msg1, &ni);
    assert(msg2Count == 0 && "no PMK, no Message 2");
    assert(ic.ic_enterprise.msg1NoPmk == 1 && ic.ic_enterprise.msg1Stashed == 1);
    assert(ic.ic_eapol_msg1.valid);

    // 8. The PMK lands through WCL: the stash answers exactly one Message 2 at replay 1.
    ieee80211_pmksa_add(&ic, (enum ieee80211_akm)ItlEnterprise::pmkAkms(ni.ni_rsnakms),
                        ni.ni_macaddr, pmk, 0);
    ieee80211_answer_stashed_msg1(&ic, &ni);
    assert(msg2Count == 1 && lastMsg2Replay == 1 && ic.ic_enterprise.msg1Replayed == 1);
    ieee80211_answer_stashed_msg1(&ic, &ni);
    assert(msg2Count == 1 && ic.ic_enterprise.msg1Replayed == 1 && "answered exactly once");

    // 9. Message 3 and 4: the handshake finishes, the port is valid, and the diag says so. The
    //    gate is live now (ni_replaycnt_ok from Message 3): the next Message 1 must count up.
    //    Message 3 left ni_replaycnt at 2, so the next Message 1 must be higher than that.
    ni.ni_replaycnt_ok = 1; ni.ni_replaycnt = 2; ni.ni_port_valid = 1;
    ic.ic_enterprise.portValid = 1;
    makeMsg1(msg1, 2, pmkid);
    ieee80211_recv_4way_msg1(&ic, msg1, &ni);   // same counter: refused (PR #1075 held)
    assert(msg2Count == 1 && "a replay of the answered counter is refused");
    makeMsg1(msg1, 3, pmkid);
    ieee80211_recv_4way_msg1(&ic, msg1, &ni);   // a higher counter: answered
    assert(msg2Count == 2 && lastMsg2Replay == 3);

    // The join's whole story, as ioreg would print it: no keys, no identities, no SSID.
    char line[256];
    ic.ic_enterprise.text(line, sizeof(line));
    printf("enterprise_join_sim: %s (host)\n", line);

    // 10. The same machine joins a personal WPA2 network: the plan is PSK, the link is NOT raised
    //     at RUN — the driver's own handshake raises it once it has keys (G7's other half).
    ieee80211com pi;
    Ifnet pifnet; NetStat pstat; pifnet.netStat = &pstat; pi.ic_ifp = &pifnet;
    TAILQ_INIT(&pi.ic_pmksa);
    ieee80211_node pn;
    memcpy(pn.ni_macaddr, "\x01\x02\x03\x04\x05\x06", 6);
    JoinRequest pj = {};
    pj.lowerAuth = 1;
    pj.upperAuth = 1u << 3;              // WPA2-PSK
    pj.keyCipher = 10;                   // the raw passphrase, as macOS hands a personal join
    pj.keyLength = 12;
    memcpy(pj.key, "testpassword", 12);
    assert(classifyLegacyAuth(pj) == LegacyAuth::Personal);
    auto pplan = planWpaJoin(pj.upperAuth, false);
    pi.ic_flags |= IEEE80211_F_RSNON;
    pn.ni_rsnakms = pplan.akms; pn.ni_rsnprotos = pplan.protos; pn.ni_port_valid = 0;
    assert(!ieee80211_run_raises_link(&pi, &pn) && "personal waits for its keys");
    pn.ni_port_valid = 1;                // the handshake finished
    assert(ieee80211_run_raises_link(&pi, &pn) && "after keys, personal raises");
    // Open: raised at once, no keys involved.
    pi.ic_flags &= ~IEEE80211_F_RSNON; pn.ni_port_valid = 0;
    assert(ieee80211_run_raises_link(&pi, &pn) && "open raises");
    puts("enterprise_join_sim: enterprise link up at RUN, personal after keys (host)");
    while (ieee80211_pmk *p = TAILQ_FIRST(&ic.ic_pmksa)) {
        TAILQ_REMOVE(&ic.ic_pmksa, p, pmk_next);
        free(p);
    }
}
'''

program = STUBS + FUNCS + MAIN
with tempfile.TemporaryDirectory(prefix="enterprise-join-sim-") as directory:
    cpp = Path(directory) / "test.cpp"
    exe = Path(directory) / "test"
    cpp.write_text(program)
    subprocess.run(["clang++", "-std=c++14", "-Wall", "-Wextra", "-DIEEE80211_STA_ONLY",
                    "-DAIRPORT_WCL", "-I", str(root / "include"), "-I", str(root / "AirportItlwm" / "WCL"),
                    "-fsanitize=address,undefined", str(cpp), "-o", str(exe)], check=True)
    subprocess.run([str(exe)], check=True)
