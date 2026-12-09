"""Replaying a four-way Message 1 that arrived before the supplicant's PMK (plan G5).

Cuts the real ieee80211_recv_4way_msg1 and ieee80211_answer_stashed_msg1 bodies and runs
them against stubs, so the stash and its one-shot replay are exercised, not reimplemented.
No firmware, RF, or eapolclient: the PMK install is a flag on the stub controller.
"""
from pathlib import Path
import subprocess
import tempfile

root = Path(__file__).resolve().parents[1]
source = (root / "itl80211/openbsd/net80211/ieee80211_pae_input.c").read_text()
stash = (root / "include/EAPOLMsg1Stash.hpp").read_text()


def block(sig):
    opening = source.index("{", source.index(sig))
    depth = 1
    end = opening + 1
    while depth:
        depth += (source[end] == "{") - (source[end] == "}")
        end += 1
    return source[opening:end]


recv_body = block("\nieee80211_recv_4way_msg1(struct ieee80211com *ic,")
answer_body = block("\nieee80211_answer_stashed_msg1(struct ieee80211com *ic,")

program = r'''
#include <cassert>
#include <cstdio>
#include <cstring>
#include <cstdint>
''' + stash + r'''
// ---- net80211 stubs: the exact field layout and symbols the two bodies touch ----
constexpr int IEEE80211_M_STA = 1, IEEE80211_M_IBSS = 2, IEEE80211_PMK_LEN = 32;
constexpr int EAPOL_KEY_NONCE_LEN = 32, EAPOL_KEY_IV_LEN = 16, EAPOL_KEY_MIC_LEN = 16;
constexpr uint8_t EAPOL_KEY_DESC_IEEE80211 = 2, IEEE80211_ELEMID_VENDOR = 221;
constexpr uint8_t IEEE80211_KDE_PMKID = 1, IEEE80211_OUI[3] = {0, 0xf2, 2};
constexpr uint32_t IEEE80211_NODE_PMK = 1u << 4, IEEE80211_NODE_RSN_NEW_PTK = 1u << 9;
constexpr int RSNA_SUPP_INITIALIZE = 0, SAE_STATE_ACCEPTED = 8, IFF_DEBUG = 0x4;
enum ieee80211_akm { IEEE80211_AKM_8021X = 1, IEEE80211_AKM_NONE = 0 };
#define BE_READ_8(p)  ((uint64_t)(p)[0] << 56 | (uint64_t)(p)[1] << 48 | (uint64_t)(p)[2] << 40 | \
    (uint64_t)(p)[3] << 32 | (uint64_t)(p)[4] << 24 | (uint64_t)(p)[5] << 16 | \
    (uint64_t)(p)[6] << 8 | (p)[7])
#define BE_READ_2(p)  ((uint16_t)((p)[0] << 8 | (p)[1]))
#define IEEE80211_ADDR_EQ(a, b) (memcmp(a, b, 6) == 0)
#define DPRINTF(x)
#define XYLog(...)
#define ether_sprintf(x) (const char *)""
static int arc4random_dummy = 0;
#define arc4random_buf(b, n) (memset(b, ++arc4random_dummy, n))
struct ieee80211_ptk { uint8_t kck[16], kek[16], tk[32]; };
// struct ieee80211_eapol_key as in net80211/ieee80211.h: 99 bytes, packed.
struct ieee80211_eapol_key { uint8_t version, type, len[2], desc, info[2], keylen[2],
    replaycnt[8], nonce[32], iv[EAPOL_KEY_IV_LEN], rsc[8], reserved[8], mic[EAPOL_KEY_MIC_LEN], paylen[2];
} __attribute__((packed));
static_assert(sizeof(ieee80211_eapol_key) == 99, "the fixed EAPOL-Key header");
struct ieee80211com { int ic_opmode = IEEE80211_M_STA; uint8_t ic_nonce[32], ic_psk[32], ic_myaddr[6];
    struct { int if_flags; const char *if_xname; } ic_if;
    struct { uint32_t is_rx_eapol_replay; } ic_stats;
    ItlEAPOL::Msg1Stash ic_eapol_msg1;
    struct { uint32_t msg1NoPmk, msg1Stashed, msg1Replayed; } ic_enterprise; };
struct ieee80211_node { int ni_rsn_supp_state = 1; uint8_t ni_macaddr[6], ni_pmk[32], ni_nonce[32];
    unsigned ni_flags = 0; uint32_t ni_rsnakms = 1; uint64_t ni_replaycnt = 0; uint8_t ni_replaycnt_ok = 0;
    struct { int sae_state; uint8_t sae_pmk[32]; } ni_sae; };
static bool ieee80211_is_8021x_akm(ieee80211_akm) { return true; }   // enterprise association
static bool ieee80211_node_allow_wpa3(ieee80211com *, ieee80211_node *) { return false; }
// A cached PMK appears when the supplicant installed it; find answers from that flag.
static bool pmkInstalled = false;
struct ieee80211_pmk { uint8_t pmk_key[32]; };
static struct ieee80211_pmk cachedPmk;
static ieee80211_pmk *ieee80211_pmksa_find(ieee80211com *, ieee80211_node *, const uint8_t *) {
    return pmkInstalled ? &cachedPmk : nullptr;
}
static void ieee80211_derive_ptk(ieee80211_akm, const uint8_t *, const uint8_t *, const uint8_t *,
                                  const uint8_t *, const uint8_t *, ieee80211_ptk *) {}
// One Message 2 sent is the whole success signal; the recv body's call is rewritten to count.
static int msg2Count = 0;
static uint64_t lastMsg2Replay = 0;
static uint32_t nowMs = 1000;
static uint32_t itlUptimeMs() { return nowMs; }
static void ieee80211_recv_4way_msg1(struct ieee80211com *ic, struct ieee80211_eapol_key *key,
                                       struct ieee80211_node *ni)
''' + recv_body.replace("(void)ieee80211_send_4way_msg2(ic, ni, key->replaycnt, &tptk);",
                        "msg2Count++; lastMsg2Replay = BE_READ_8(key->replaycnt);") + r'''
static void ieee80211_answer_stashed_msg1(struct ieee80211com *ic, struct ieee80211_node *ni)
''' + answer_body + r'''
// A real Message 1: the fixed header, an ANonce, and one PMKID KDE — id, length 20,
// OUI, KDE type, and the PMKID from byte 6 (recv passes &pmkid[6] to find).
static void makeMsg1(ieee80211_eapol_key *k, uint8_t replaycnt, const uint8_t *pmkid) {
    memset(k, 0, sizeof(*k) + 22);
    k->version = 1; k->type = 3;   // EAPOL-Key
    k->desc = EAPOL_KEY_DESC_IEEE80211;
    k->info[1] = 0x80 | 0x20;     // KeyACK | Secure
    k->replaycnt[7] = replaycnt;
    for (int i = 0; i < 32; ++i) k->nonce[i] = uint8_t(0xA0 + i);
    k->paylen[1] = 22;
    uint8_t *kde = (uint8_t *)&k[1];
    kde[0] = IEEE80211_ELEMID_VENDOR; kde[1] = 20;
    memcpy(kde + 2, IEEE80211_OUI, 3); kde[5] = IEEE80211_KDE_PMKID;
    memcpy(kde + 6, pmkid, 16);
}
int main() {
    ieee80211com ic; ieee80211_node ni;
    memcpy(ni.ni_macaddr, "\x01\x02\x03\x04\x05\x06", 6);
    const uint8_t pmkid[16] = {0x11,1,2,3,4,5,6,7,8,9,10,11,12,13,14,0x99};
    // The frame is the fixed header plus its Key Data.
    uint8_t msg1Buf[sizeof(ieee80211_eapol_key) + 22];
    ieee80211_eapol_key *msg1 = (ieee80211_eapol_key *)msg1Buf;
    makeMsg1(msg1, 1, pmkid);

    // No PMK yet: nothing is sent, and the Message 1 is stashed for replay.
    pmkInstalled = false; msg2Count = 0; ic.ic_enterprise.msg1NoPmk = ic.ic_enterprise.msg1Stashed = 0;
    ieee80211_recv_4way_msg1(&ic, msg1, &ni);
    assert(msg2Count == 0 && "no PMK, no Message 2");
    assert(ic.ic_enterprise.msg1NoPmk == 1 && ic.ic_enterprise.msg1Stashed == 1);
    assert(ic.ic_eapol_msg1.valid && "the Message 1 is kept for replay");
    // ni_replaycnt_ok is 0 until Message 3, so the monotonicity gate is skipped and an AP
    // retransmission with any counter still passes and replaces the stash with the newest.
    ni.ni_replaycnt_ok = 0; ni.ni_replaycnt = 0;
    nowMs += 100;
    makeMsg1(msg1, 2, pmkid);
    ieee80211_recv_4way_msg1(&ic, msg1, &ni);
    assert(ic.ic_eapol_msg1.valid && "the newest Message 1 replaced the older one");

    // The supplicant installs the PMK: the stashed frame is answered with exactly one Message 2.
    pmkInstalled = true; msg2Count = 0; ic.ic_enterprise.msg1Replayed = 0;
    ieee80211_answer_stashed_msg1(&ic, &ni);
    assert(msg2Count == 1 && lastMsg2Replay == 2 && ic.ic_enterprise.msg1Replayed == 1);
    // Exactly once: a second call finds the stash empty.
    ieee80211_answer_stashed_msg1(&ic, &ni);
    assert(msg2Count == 1 && ic.ic_enterprise.msg1Replayed == 1 && "answered once");
    // Once ni_replaycnt_ok is set, the gate is live: the same counter is refused, a higher
    // one answered (PR #1075 held).
    ni.ni_replaycnt_ok = 1; ni.ni_replaycnt = 5;
    msg2Count = 0;
    makeMsg1(msg1, 5, pmkid);
    ieee80211_recv_4way_msg1(&ic, msg1, &ni);
    assert(msg2Count == 0 && "same replay counter after ok is refused");
    makeMsg1(msg1, 6, pmkid);
    ieee80211_recv_4way_msg1(&ic, msg1, &ni);
    assert(msg2Count == 1 && lastMsg2Replay == 6 && "a higher replay counter is answered");
    puts("enterprise_msg1_replay: no PMK stashes, install answers once, replay gate held (host)");
}
'''
with tempfile.TemporaryDirectory(prefix="enterprise-msg1-replay-") as directory:
    cpp = Path(directory) / "test.cpp"
    exe = Path(directory) / "test"
    cpp.write_text(program)
    subprocess.run(["clang++", "-std=c++14", "-Wall", "-Wextra", "-fsanitize=address,undefined",
                    str(cpp), "-o", str(exe)], check=True)
    subprocess.run([str(exe)], check=True)
